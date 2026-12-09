// Package remote reads, backs up and atomically replaces a user's
// ~/.ssh/authorized_keys on a server over an established SSH connection.
//
// SFTP is used when the server offers the sftp subsystem. Otherwise a
// fallback runs small POSIX sh scripts whose output is framed by random
// markers, so banners and other noise from the login shell are ignored, and
// whose payloads travel base64-encoded, so the exact bytes are preserved.
//
// Invariants shared by both transports:
//   - A replacement is written to a temporary file in the same directory,
//     given its final mode, checked for size and then renamed over the
//     target, so the target is always either the old or the new content.
//   - Nothing is ever read, written, backed up or removed through a
//     symbolic link: a symlinked authorized_keys is reported, not followed.
//   - Only ~/.ssh/authorized_keys and its rossh backups are ever touched.
//   - Nothing is modified unless authorized_keys (when it exists) and the
//     file being replaced or removed are owned by the login user. A file
//     owned by someone else, typically root, was put there on purpose and
//     is reported as ErrForeignOwner instead of being replaced.
//   - An existing authorized_keys is only ever replaced by a single atomic
//     rename. It is never deleted first, not even briefly; where no atomic
//     rename is available, the write fails with ErrAtomicReplaceUnsupported.
//
// Paths are relative to the login directory, which is where both the SFTP
// server and the login shell start.
package remote

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"time"

	"github.com/idsulik/rossh/internal/sshclient"
)

// AuthorizedKeysPath is the authorized_keys file, relative to the login
// directory.
const AuthorizedKeysPath = ".ssh/authorized_keys"

// BackupTimeFormat is the UTC timestamp format of backup names.
const BackupTimeFormat = "20060102T150405Z"

// FileInfo describes authorized_keys as found on the server.
type FileInfo struct {
	// Exists reports whether anything exists at the path.
	Exists bool
	// IsSymlink reports that the path is a symbolic link. Its target is
	// never read or written, and the returned contents are empty.
	IsSymlink bool
	// Mode holds the permission bits (fs.ModePerm) of the file, or of the
	// link itself when IsSymlink is set.
	Mode fs.FileMode
}

// Remote performs the authorized_keys operations rossh needs on one server.
// A Remote stays usable for as long as its connection is open; it holds no
// locks between calls and needs no closing of its own. Calls should not be
// made concurrently.
//
// Cancelling a context makes the call return promptly. If a write was in
// progress, authorized_keys holds either the old or the new content, never
// a mix. A request already sent to a stalled server cannot be recalled: it
// may still complete later, even after a read on the same connection has
// shown the old content, and even after the connection is closed (closing
// does not wait for the server). A write abandoned this way returns a
// *PendingWriteError; its Wait reports the real outcome once it is known.
type Remote interface {
	// ReadAuthorizedKeys returns the contents and description of
	// authorized_keys. A missing file is not an error: it is reported with
	// FileInfo.Exists unset. A symlink is reported with IsSymlink set and no
	// contents.
	ReadAuthorizedKeys(ctx context.Context) ([]byte, FileInfo, error)
	// WriteAuthorizedKeys atomically replaces authorized_keys with data and
	// mode (permission bits only, and readable by the owner). ~/.ssh is
	// created with mode 0700 if it is missing. It fails with ErrSymlink if
	// authorized_keys is a symlink, with ErrForeignOwner if it is owned by
	// another user, and with ErrAtomicReplaceUnsupported if the server
	// offers no way to replace it atomically; in each case authorized_keys
	// is left untouched.
	WriteAuthorizedKeys(ctx context.Context, data []byte, mode fs.FileMode) error
	// Backup copies authorized_keys to authorized_keys.rossh-<ts> in the
	// same directory with the same mode, and returns the backup's path
	// relative to the login directory. ts must be in BackupTimeFormat. An
	// existing backup is never overwritten (fs.ErrExist). It fails with
	// ErrForeignOwner if authorized_keys is owned by another user.
	Backup(ctx context.Context, ts string) (path string, err error)
	// Remove deletes a backup made by Backup. Any other path is refused.
	// A missing backup yields an error wrapping fs.ErrNotExist. It fails
	// with ErrForeignOwner if authorized_keys or the backup is owned by
	// another user.
	Remove(ctx context.Context, path string) error
	// Ping makes a trivial round trip to the server.
	Ping(ctx context.Context) error
}

// PendingWriteError is returned (possibly wrapped) by WriteAuthorizedKeys
// when its context ended before the server answered. It wraps the
// context's error, so errors.Is(err, context.DeadlineExceeded) still holds.
// The write may still complete on the server: Wait reports what really
// happened once the transport learns it.
type PendingWriteError struct {
	// Err is the context's error.
	Err error

	done     chan struct{}
	replaced bool
	known    bool
}

// NewPendingWriteError returns a PendingWriteError for err and the function
// that settles it, for transports and test doubles. settle must be called
// exactly once: replaced reports whether the file was replaced, and known
// whether that is certain (false when the connection was lost first).
func NewPendingWriteError(err error) (*PendingWriteError, func(replaced, known bool)) {
	e := &PendingWriteError{Err: err, done: make(chan struct{})}
	return e, func(replaced, known bool) {
		e.replaced, e.known = replaced, known
		close(e.done)
	}
}

func (e *PendingWriteError) Error() string {
	return fmt.Sprintf("%v: the file may or may not have been replaced", e.Err)
}

func (e *PendingWriteError) Unwrap() error { return e.Err }

// Wait waits until the outcome of the abandoned write is settled or ctx is
// done. known is false if ctx ended first or the outcome can never be
// learned (for example, the connection was lost before the server
// answered); replaced is meaningful only when known is true.
func (e *PendingWriteError) Wait(ctx context.Context) (replaced, known bool) {
	select {
	case <-e.done:
		return e.replaced, e.known
	case <-ctx.Done():
		select {
		case <-e.done:
			return e.replaced, e.known
		default:
			return false, false
		}
	}
}

var (
	// ErrSymlink is returned when a file rossh would modify or copy is a
	// symbolic link.
	ErrSymlink = errors.New("is a symbolic link; rossh does not modify symlinked files")
	// ErrNotRegular is returned when a path holds something other than a
	// regular file, such as a directory.
	ErrNotRegular = errors.New("is not a regular file")
	// ErrForeignOwner is returned, before anything is modified, when
	// authorized_keys or a file rossh would replace or remove is owned by
	// a user other than the one logged in.
	ErrForeignOwner = errors.New("is owned by another user; rossh does not modify it")
	// ErrAtomicReplaceUnsupported is returned when the server can replace
	// authorized_keys neither with the SFTP posix-rename extension nor
	// with a shell command. authorized_keys is left untouched.
	ErrAtomicReplaceUnsupported = errors.New("the server offers no atomic way to replace the file (no SFTP posix-rename and no shell access)")
)

var (
	backupTSRe   = regexp.MustCompile(`^\d{8}T\d{6}Z$`)
	backupPathRe = regexp.MustCompile(`^\.ssh/authorized_keys\.rossh-\d{8}T\d{6}Z$`)
	// filePathRe is the shape of every path handed to a backend: a plain
	// file name directly inside .ssh. Backends rely on it, in particular
	// the shell backend, which embeds paths in scripts.
	filePathRe = regexp.MustCompile(`^\.ssh/[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	// tempPathRe is the shape of the names tempName returns.
	tempPathRe = regexp.MustCompile(`^\.ssh/\.[A-Za-z0-9_][A-Za-z0-9._-]*\.rossh-tmp-[0-9a-f]{32}$`)
)

// maxFileSize bounds the size of files read from or written to a server.
const maxFileSize = 8 << 20

// backend is a transport's file primitives. All paths satisfy filePathRe.
type backend interface {
	// read returns the contents and description of the file at p without
	// following a symlink: for a symlink, it returns no data. A missing
	// file yields Exists unset and no error. Anything other than a regular
	// file or a symlink yields ErrNotRegular.
	read(ctx context.Context, p string) ([]byte, FileInfo, error)
	// write atomically creates or replaces p with data and mode, creating
	// p's directory with mode 0700 if missing. It refuses a symlink
	// (ErrSymlink) or non-regular file (ErrNotRegular) at p and, unless
	// replace is set, any existing file (fs.ErrExist).
	write(ctx context.Context, p string, data []byte, mode fs.FileMode, replace bool) error
	// remove deletes the regular file p. A symlink yields ErrSymlink, a
	// missing file fs.ErrNotExist.
	remove(ctx context.Context, p string) error
	// checkOwner returns ErrForeignOwner if p exists (as anything,
	// including a symlink) and is not owned by the login user, and nil if
	// it is or if p does not exist.
	//
	// write (when p exists) and remove make the same check on their
	// target before changing anything.
	checkOwner(ctx context.Context, p string) error
	// ping makes a trivial round trip.
	ping(ctx context.Context) error
}

// remote implements Remote on top of a backend. It owns all validation of
// paths, timestamps and modes, so that backends only see safe values.
type remote struct {
	b         backend
	transport string
}

// Open returns a Remote that uses SFTP if the server offers the sftp
// subsystem, and the shell fallback otherwise. The Remote lives as long as
// c: closing c releases everything it uses.
func Open(ctx context.Context, c *sshclient.Conn) (Remote, error) {
	if c == nil || c.Client == nil {
		return nil, errors.New("remote: no connection")
	}
	sc, sftpErr := newSFTPClient(ctx, c.Client)
	if sftpErr == nil {
		// Shell commands, where the server allows them, help SFTP find the
		// login user and replace files on servers without posix-rename.
		return &remote{b: &sftpBackend{c: sc, exec: sshRunner(c.Client)}, transport: "sftp"}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := &remote{b: &shellBackend{run: sshRunner(c.Client)}, transport: "shell"}
	if err := r.Ping(ctx); err != nil {
		return nil, fmt.Errorf("remote: SFTP is unavailable (%v) and the shell fallback failed: %w", sftpErr, err)
	}
	return r, nil
}

// Transport returns "sftp" or "shell" for a Remote returned by Open, and ""
// for any other value.
func Transport(r Remote) string {
	if rr, ok := r.(*remote); ok {
		return rr.transport
	}
	return ""
}

func (r *remote) ReadAuthorizedKeys(ctx context.Context) ([]byte, FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, FileInfo{}, err
	}
	data, info, err := r.b.read(ctx, AuthorizedKeysPath)
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("read %s: %w", AuthorizedKeysPath, err)
	}
	return data, info, nil
}

func (r *remote) WriteAuthorizedKeys(ctx context.Context, data []byte, mode fs.FileMode) error {
	if err := checkMode(mode); err != nil {
		return err
	}
	if len(data) > maxFileSize {
		return fmt.Errorf("write %s: %d bytes exceeds the %d byte limit", AuthorizedKeysPath, len(data), maxFileSize)
	}
	if err := ctx.Err(); err != nil {
		pe, settle := NewPendingWriteError(err)
		settle(false, true) // nothing was sent
		return pe
	}
	if err := r.b.write(ctx, AuthorizedKeysPath, data, mode, true); err != nil {
		var pe *PendingWriteError
		if cerr := ctx.Err(); cerr != nil && errors.Is(err, cerr) && !errors.As(err, &pe) {
			// The transport cannot tell what became of the request (the
			// shell's command was abandoned mid-way).
			var settle func(bool, bool)
			pe, settle = NewPendingWriteError(cerr)
			settle(false, false)
			err = pe
		}
		return fmt.Errorf("write %s: %w", AuthorizedKeysPath, err)
	}
	return nil
}

func (r *remote) Backup(ctx context.Context, ts string) (string, error) {
	if !backupTSRe.MatchString(ts) {
		return "", fmt.Errorf("backup: timestamp %q is not in the %s format", ts, BackupTimeFormat)
	}
	if _, err := time.Parse(BackupTimeFormat, ts); err != nil {
		return "", fmt.Errorf("backup: invalid timestamp %q: %w", ts, err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dst := AuthorizedKeysPath + ".rossh-" + ts
	if err := r.b.checkOwner(ctx, AuthorizedKeysPath); err != nil {
		return "", fmt.Errorf("backup: %s %w", AuthorizedKeysPath, err)
	}
	data, info, err := r.b.read(ctx, AuthorizedKeysPath)
	switch {
	case err != nil:
		return "", fmt.Errorf("backup: read %s: %w", AuthorizedKeysPath, err)
	case !info.Exists:
		return "", fmt.Errorf("backup: %s: %w", AuthorizedKeysPath, fs.ErrNotExist)
	case info.IsSymlink:
		return "", fmt.Errorf("backup: %s %w", AuthorizedKeysPath, ErrSymlink)
	}
	if err := r.b.write(ctx, dst, data, info.Mode, false); err != nil {
		return "", fmt.Errorf("backup to %s: %w", dst, err)
	}
	return dst, nil
}

func (r *remote) Remove(ctx context.Context, p string) error {
	if !backupPathRe.MatchString(p) {
		return fmt.Errorf("remove: refusing %q: only rossh backups of %s can be removed", p, AuthorizedKeysPath)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.b.checkOwner(ctx, AuthorizedKeysPath); err != nil {
		return fmt.Errorf("remove %s: %s %w", p, AuthorizedKeysPath, err)
	}
	if err := r.b.remove(ctx, p); err != nil {
		return fmt.Errorf("remove %s: %w", p, err)
	}
	return nil
}

func (r *remote) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := r.b.ping(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	return nil
}

// checkMode accepts permission bits only, and requires the owner to be able
// to read the file: sshd reads authorized_keys as the user, so a file the
// owner cannot read would lock them out.
func checkMode(mode fs.FileMode) error {
	if mode&^fs.ModePerm != 0 {
		return fmt.Errorf("write %s: mode %v has bits other than permissions", AuthorizedKeysPath, mode)
	}
	if mode&0o400 == 0 {
		return fmt.Errorf("write %s: mode %04o is not readable by the owner", AuthorizedKeysPath, uint32(mode))
	}
	return nil
}

// checkPath guards every backend entry point.
func checkPath(p string) error {
	if !filePathRe.MatchString(p) {
		return fmt.Errorf("unsupported path %q", p)
	}
	return nil
}

// tempName returns a fresh, hidden temporary name next to p.
func tempName(p, nonce string) string {
	return path.Dir(p) + "/." + path.Base(p) + ".rossh-tmp-" + nonce
}
