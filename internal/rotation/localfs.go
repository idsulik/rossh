package rotation

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/authkeys"
)

// Local key files are moved with these helpers. They never overwrite a key
// that is not accounted for, they make every new file complete before it
// appears under its final name, and they create files with mode 0600 and
// directories with mode 0700 (on Windows the inherited ACL of ~/.ssh
// applies).

// exists reports whether anything (including a symlink) is at p. Errors
// other than "does not exist" are returned.
func exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, err
	}
}

// fileFingerprint returns the SHA256 fingerprint of the private key file at
// p without asking for a passphrase. OpenSSH-format keys carry their public
// half in the clear; for an older encrypted format the "<p>.pub" next to it
// is used.
func fileFingerprint(p string) (string, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	raw, err := ssh.ParseRawPrivateKey(data)
	clear(data)
	if err == nil {
		s, err := ssh.NewSignerFromKey(raw)
		if err != nil {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		return ssh.FingerprintSHA256(s.PublicKey()), nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return "", fmt.Errorf("%s is not a private key: %w", p, err)
	}
	if missing.PublicKey != nil {
		return ssh.FingerprintSHA256(missing.PublicKey), nil
	}
	fp, perr := pubFingerprint(p + ".pub")
	if perr != nil {
		return "", fmt.Errorf("%s is encrypted and %s.pub cannot be read: %w", p, p, perr)
	}
	return fp, nil
}

// pubFingerprint returns the fingerprint of the first key in the public key
// file at p.
func pubFingerprint(p string) (string, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	for _, l := range authkeys.Parse(data).Lines {
		if l.IsKey {
			return l.Fingerprint, nil
		}
	}
	return "", fmt.Errorf("%s holds no public key", p)
}

// holds reports whether the private key file at p has fingerprint fp. A
// missing or unreadable file does not.
func holds(p, fp string) bool {
	got, err := fileFingerprint(p)
	return err == nil && got == fp
}

// holdsPub is holds for public key files.
func holdsPub(p, fp string) bool {
	got, err := pubFingerprint(p)
	return err == nil && got == fp
}

// mkdirPrivate creates the directory p with mode 0700 if it does not exist.
// An existing p must be a real directory.
func mkdirPrivate(p string) error {
	err := os.Mkdir(p, 0o700)
	if err == nil || !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s exists and is not a directory", p)
	}
	return nil
}

// copyFile copies src to dst, which must not exist. The copy is written to
// a temporary file in dst's directory with mode 0600, synced and only then
// renamed to dst, so dst never exists half-written.
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	defer clear(data)
	if ok, err := exists(dst); err != nil || ok {
		if err == nil {
			err = fmt.Errorf("%s already exists", dst)
		}
		return err
	}
	tmp := dst + ".rossh-tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// Read it back: the copy is all that will be left of the original.
		var back []byte
		if back, err = os.ReadFile(tmp); err == nil && !bytes.Equal(back, data) {
			err = errors.New("the copy differs from the original")
		}
		clear(back)
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("copy %s to %s: %w", src, dst, err)
	}
	syncDir(filepath.Dir(dst))
	return nil
}

// rename moves src to dst and syncs the directories involved. On every
// platform os.Rename replaces an existing dst (on Windows through
// MoveFileEx with MOVEFILE_REPLACE_EXISTING); callers check dst first
// unless replacing it is intended.
func rename(src, dst string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	syncDir(filepath.Dir(dst))
	if d := filepath.Dir(src); d != filepath.Dir(dst) {
		syncDir(d)
	}
	return nil
}

// syncDir makes a rename or new file in dir durable where the platform
// supports it. Errors are ignored: Windows cannot sync directories.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// removeIfExists removes p; a missing p is not an error.
func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// overwrite replaces the contents of the regular file p with random bytes
// in place and syncs it.
//
// This is "secure-ish" deletion only. It cannot reach copies that the file
// system or hardware keep elsewhere: SSDs remap writes to fresh flash cells
// (wear levelling), copy-on-write file systems such as APFS, Btrfs and ZFS
// write the new bytes to new blocks and may keep the old ones in snapshots,
// journaling file systems may hold old data in their journal, and backups
// (Time Machine, cloud sync) keep their own copies. It does protect against
// casual recovery from the file's own blocks on simple file systems.
func overwrite(p string) error {
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err == nil {
		buf := make([]byte, 32*1024)
		for left := fi.Size(); left > 0 && err == nil; {
			n := int64(len(buf))
			if left < n {
				n = left
			}
			if _, err = rand.Read(buf[:n]); err == nil {
				_, err = f.Write(buf[:n])
			}
			left -= n
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// quiet returns a context that is already cancelled. The keyring returns
// cached and unencrypted keys for it but never asks for a passphrase.
func quiet() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}
