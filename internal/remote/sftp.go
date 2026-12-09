package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sync"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// posixRenameExt is the OpenSSH extension that renames over an existing
// file atomically, like rename(2).
const posixRenameExt = "posix-rename@openssh.com"

// errRenameUnsupported reports that the server cannot replace a file
// atomically with posix-rename.
var errRenameUnsupported = errors.New("posix-rename is not supported")

// newSFTPClient starts the sftp subsystem on c. It fails if the server
// does not offer the subsystem or the SFTP handshake fails.
func newSFTPClient(ctx context.Context, c *ssh.Client) (*sftp.Client, error) {
	type result struct {
		c   *sftp.Client
		err error
	}
	ch := make(chan result, 1)
	go func() {
		sc, err := sftp.NewClient(c)
		ch <- result{sc, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// sftpBackend implements backend over one long-lived SFTP session.
//
// SFTP has no way to ask who the login user is, and plain SFTP rename
// cannot replace an existing file. Where the server also allows shell
// commands, exec is used for both: id -u gives the login UID, and mv gives
// an atomic replacement when posix-rename is missing. exec may be nil.
type sftpBackend struct {
	c    *sftp.Client
	exec runFunc

	mu       sync.Mutex // guards uid and uidKnown
	uid      uint32
	uidKnown bool
}

// loginUID returns the login user's UID, found once and then cached. It
// prefers id -u through exec, which is exact. Without shell access it
// falls back to the owner of the login directory, which is the user on any
// conventional system. Every write also checks that its temporary file,
// which the server creates as the login user, has this owner, so a wrong
// guess makes writes fail instead of passing the ownership check.
func (s *sftpBackend) loginUID(ctx context.Context) (uint32, error) {
	s.mu.Lock()
	uid, known := s.uid, s.uidKnown
	s.mu.Unlock()
	if known {
		return uid, nil
	}
	uid, err := s.discoverUID(ctx)
	if err != nil {
		return 0, fmt.Errorf("determine the login user: %w", err)
	}
	s.mu.Lock()
	s.uid, s.uidKnown = uid, true
	s.mu.Unlock()
	return uid, nil
}

func (s *sftpBackend) discoverUID(ctx context.Context) (uint32, error) {
	if s.exec != nil {
		if n, err := (&shellBackend{run: s.exec}).uid(ctx); err == nil {
			return uint32(n), nil
		}
	}
	fi, err := s.c.Stat(".")
	if err != nil {
		return 0, err
	}
	return ownerOf(fi)
}

// ownerOf returns the owner UID the server reported for fi.
func ownerOf(fi fs.FileInfo) (uint32, error) {
	st, ok := fi.Sys().(*sftp.FileStat)
	if !ok {
		return 0, errors.New("the server did not report file owners")
	}
	return st.UID, nil
}

// ownedByLogin returns ErrForeignOwner unless fi is owned by the login
// user.
func (s *sftpBackend) ownedByLogin(ctx context.Context, fi fs.FileInfo) error {
	login, err := s.loginUID(ctx)
	if err != nil {
		return err
	}
	owner, err := ownerOf(fi)
	if err != nil {
		return err
	}
	if owner != login {
		return fmt.Errorf("%w (owner UID %d, login UID %d)", ErrForeignOwner, owner, login)
	}
	return nil
}

func (s *sftpBackend) checkOwner(ctx context.Context, p string) error {
	if err := checkPath(p); err != nil {
		return err
	}
	return s.guarded(ctx, func() error {
		fi, err := s.c.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return s.ownedByLogin(ctx, fi)
	})
}

// guarded runs f and returns its result, or ctx's error as soon as ctx is
// done. SFTP requests cannot be interrupted, and on a stalled connection
// they never return, so f is abandoned on cancellation; it runs to its end,
// or fails when the connection is closed, in the background. Callers must
// not touch state f writes unless guarded returns f's own result.
func (s *sftpBackend) guarded(ctx context.Context, f func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return wait(ctx, f)
}

// wait runs f in a goroutine and waits for it or for ctx, whichever comes
// first. A result that is already available wins over cancellation.
func wait(ctx context.Context, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		select {
		case err := <-done:
			return err
		default:
			return ctx.Err()
		}
	}
}

// describe converts the result of Lstat.
func describe(fi fs.FileInfo) (FileInfo, error) {
	info := FileInfo{Exists: true, Mode: fi.Mode().Perm()}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		info.IsSymlink = true
	case !fi.Mode().IsRegular():
		return FileInfo{}, ErrNotRegular
	}
	return info, nil
}

func (s *sftpBackend) read(ctx context.Context, p string) ([]byte, FileInfo, error) {
	if err := checkPath(p); err != nil {
		return nil, FileInfo{}, err
	}
	// Written by the guarded function, read only if it completes.
	var data []byte
	var info FileInfo
	err := s.guarded(ctx, func() error {
		fi, err := s.c.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info, err = describe(fi); err != nil || info.IsSymlink {
			return err
		}
		data, err = s.readFile(p)
		return err
	})
	if err != nil {
		return nil, FileInfo{}, err
	}
	return data, info, nil
}

func (s *sftpBackend) readFile(p string) ([]byte, error) {
	f, err := s.c.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("file is larger than %d bytes", maxFileSize)
	}
	return data, nil
}

func (s *sftpBackend) write(ctx context.Context, p string, data []byte, mode fs.FileMode, replace bool) error {
	if err := checkPath(p); err != nil {
		return err
	}
	// The guarded function may outlive this call; it must not share the
	// caller's buffer.
	data = bytes.Clone(data)
	tmp := tempName(p, newNonce())
	var existed bool
	err := s.guarded(ctx, func() (err error) {
		created := false
		defer func() {
			// Clean up on failure, and also when the caller has given up
			// on this call, since it will never commit the file.
			if err == nil {
				err = ctx.Err()
			}
			if err != nil && created {
				_ = s.c.Remove(tmp)
			}
		}()

		if err := s.ensureDir(path.Dir(p)); err != nil {
			return err
		}
		fi, err := s.c.Lstat(p)
		switch {
		case err == nil:
			if _, err := describe(fi); err != nil {
				return err
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				return ErrSymlink
			}
			if err := s.ownedByLogin(ctx, fi); err != nil {
				return err
			}
			if !replace {
				return fs.ErrExist
			}
			existed = true
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}

		f, err := s.c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return fmt.Errorf("create temporary file: %w", err)
		}
		created = true
		if err := s.fill(f, tmp, data, mode); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close temporary file: %w", err)
		}
		// Check what actually landed on the server before committing.
		fi, err = s.c.Lstat(tmp)
		if err != nil {
			return fmt.Errorf("stat temporary file: %w", err)
		}
		if !fi.Mode().IsRegular() || fi.Size() != int64(len(data)) || fi.Mode().Perm() != mode {
			return fmt.Errorf("temporary file has size %d and mode %v, want %d and %v", fi.Size(), fi.Mode(), len(data), mode)
		}
		// The server created tmp as the login user: if its owner differs
		// from loginUID, the ownership checks cannot be trusted.
		if err := s.ownedByLogin(ctx, fi); err != nil {
			return fmt.Errorf("temporary file: %w; the login user could not be determined reliably", err)
		}
		return nil
	})
	if err != nil {
		if cerr := ctx.Err(); cerr != nil && errors.Is(err, cerr) {
			// Abandoned before the commit: the preparation never renames
			// anything over p, so p is certainly not replaced.
			pe, settle := NewPendingWriteError(cerr)
			settle(false, true)
			return pe
		}
		return err
	}

	if err := ctx.Err(); err != nil {
		_ = s.c.Remove(tmp)
		pe, settle := NewPendingWriteError(err)
		settle(false, true)
		return pe
	}
	// The commit runs to its end even if the caller stops waiting, so a
	// cancellation never leaves it half-done. Its result settles the
	// PendingWriteError the caller got.
	done := make(chan error, 1)
	go func() { done <- s.commit(context.WithoutCancel(ctx), tmp, p, replace, existed) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	select {
	case err := <-done:
		return err
	default:
	}
	pe, settle := NewPendingWriteError(ctx.Err())
	go func() {
		err := <-done
		settle(err == nil, err == nil || refused(err))
	}()
	return pe
}

// refused reports whether a commit error is the server's answer that the
// rename was not done, as opposed to a lost connection, after which the
// rename may or may not have happened.
func refused(err error) bool {
	if errors.Is(err, ErrAtomicReplaceUnsupported) {
		return true // p was never touched
	}
	var st *sftp.StatusError
	return errors.As(err, &st) && !errors.Is(err, sftp.ErrSSHFxConnectionLost) && st.Code != uint32(sftp.ErrSSHFxConnectionLost)
}

// commit moves the finished temporary file into place with one atomic
// rename, removing it if that fails. An existing p is never removed first.
func (s *sftpBackend) commit(ctx context.Context, tmp, p string, replace, existed bool) error {
	removeTmp := func() { _ = s.c.Remove(tmp) }
	if !replace || !existed {
		// Nothing to replace. SSH_FXP_RENAME never replaces an existing
		// file on OpenSSH, so a file that appeared meanwhile is kept.
		if err := s.c.Rename(tmp, p); err != nil {
			removeTmp()
			return fmt.Errorf("rename temporary file: %w", err)
		}
		return nil
	}
	err := s.posixRename(tmp, p)
	if err == nil {
		return nil
	}
	if !errors.Is(err, errRenameUnsupported) {
		removeTmp()
		return fmt.Errorf("rename temporary file: %w", err)
	}
	return s.replaceViaShell(ctx, tmp, p)
}

// fill sets the temporary file's mode, then writes and syncs data.
func (s *sftpBackend) fill(f *sftp.File, tmp string, data []byte, mode fs.FileMode) error {
	// The mode is set before any content is written, so the file never
	// holds data under the server's default mode.
	if err := s.c.Chmod(tmp, mode); err != nil {
		return fmt.Errorf("set mode of temporary file: %w", err)
	}
	if len(data) > 0 {
		n, err := f.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return fmt.Errorf("write temporary file: %w", err)
		}
	}
	if err := f.Sync(); err != nil && !isUnsupported(err) {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	return nil
}

// posixRename atomically renames tmp over p, or returns
// errRenameUnsupported if the server lacks the extension.
func (s *sftpBackend) posixRename(tmp, p string) error {
	if _, ok := s.c.HasExtension(posixRenameExt); !ok {
		return errRenameUnsupported
	}
	err := s.c.PosixRename(tmp, p)
	if isUnsupported(err) {
		return errRenameUnsupported
	}
	return err
}

// replaceViaShell replaces p with tmp on servers without posix-rename,
// using mv (a rename(2) within one directory) over a shell command. Without
// shell access there is no atomic way to replace p: the temporary file is
// removed, p is left untouched, and ErrAtomicReplaceUnsupported is
// returned. Deleting p first and renaming afterwards is never done, since
// a failure in between would leave the user without authorized_keys.
func (s *sftpBackend) replaceViaShell(ctx context.Context, tmp, p string) error {
	removeTmp := func() { _ = s.c.Remove(tmp) }
	if s.exec == nil {
		removeTmp()
		return ErrAtomicReplaceUnsupported
	}
	sh := &shellBackend{run: s.exec}
	if err := sh.ping(ctx); err != nil {
		removeTmp()
		return fmt.Errorf("%w (shell: %v)", ErrAtomicReplaceUnsupported, err)
	}
	if err := sh.rename(ctx, tmp, p); err != nil {
		removeTmp()
		return fmt.Errorf("rename temporary file with mv: %w", err)
	}
	return nil
}

// ensureDir creates dir with mode 0700 if it does not exist. An existing
// directory, or a symlink to one, is used as it is.
func (s *sftpBackend) ensureDir(dir string) error {
	fi, err := s.c.Stat(dir)
	switch {
	case err == nil:
		if !fi.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", dir)
		}
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := s.c.Mkdir(dir); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	if err := s.c.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("set mode of %s: %w", dir, err)
	}
	return nil
}

func (s *sftpBackend) remove(ctx context.Context, p string) error {
	if err := checkPath(p); err != nil {
		return err
	}
	return s.guarded(ctx, func() error {
		fi, err := s.c.Lstat(p)
		if err != nil {
			return err
		}
		if _, err := describe(fi); err != nil {
			return err
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return ErrSymlink
		}
		if err := s.ownedByLogin(ctx, fi); err != nil {
			return err
		}
		return s.c.Remove(p)
	})
}

func (s *sftpBackend) ping(ctx context.Context) error {
	return s.guarded(ctx, func() error {
		_, err := s.c.Getwd()
		return err
	})
}

// isUnsupported reports an SSH_FX_OP_UNSUPPORTED status.
func isUnsupported(err error) bool {
	var se *sftp.StatusError
	return errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxOpUnsupported
}
