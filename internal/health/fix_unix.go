//go:build unix

package health

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// tighten sets path to mode when its permission bits include any of bad.
// The file is opened without following symbolic links and changed through
// that descriptor, so a link swapped in after the check cannot redirect the
// change. It reports whether the mode changed.
func tighten(path string, wantDir bool, bad, mode uint32) (bool, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if wantDir {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return false, fmt.Errorf("%s is a symbolic link; rossh does not change its permissions", path)
		}
		return false, fmt.Errorf("open %s: %w", path, err)
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	kind := uint32(st.Mode) & syscall.S_IFMT
	switch {
	case wantDir && kind != syscall.S_IFDIR:
		return false, fmt.Errorf("%s is not a directory", path)
	case !wantDir && kind != syscall.S_IFREG:
		return false, fmt.Errorf("%s is not a regular file", path)
	case st.Uid != uint32(os.Getuid()):
		return false, fmt.Errorf("%s belongs to another user; rossh only changes your own files", path)
	}
	if uint32(st.Mode)&0o777&bad == 0 {
		return false, nil
	}
	if err := syscall.Fchmod(fd, mode); err != nil {
		return false, fmt.Errorf("chmod %s: %w", path, err)
	}
	return true, nil
}
