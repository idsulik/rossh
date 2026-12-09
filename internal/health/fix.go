package health

import (
	"errors"
	"fmt"
	"path/filepath"
)

// ErrFixUnsupported is returned by FixPermissions where file modes do not
// apply (Windows).
var ErrFixUnsupported = errors.New("fixing permissions is only available on macOS and Linux")

// FixPermissions tightens the modes that Check reports: sshDir becomes 0700
// if other users can write to it, and each private key in keyPaths becomes
// 0600 if other users can access it. Only the user's own files are changed:
// a path that is not directly inside sshDir, a symbolic link, a file of
// another type or a file owned by someone else is refused. Files whose mode
// is already fine are left alone. It returns the paths it changed.
func FixPermissions(sshDir string, keyPaths []string) ([]string, error) {
	if !PermissionChecks() {
		return nil, ErrFixUnsupported
	}
	if sshDir == "" {
		return nil, errors.New("no SSH directory")
	}
	dir := filepath.Clean(sshDir)
	var changed []string
	var errs []error
	if ok, err := tighten(dir, true, 0o022, 0o700); err != nil {
		errs = append(errs, err)
	} else if ok {
		changed = append(changed, dir)
	}
	for _, p := range keyPaths {
		p = filepath.Clean(p)
		if filepath.Dir(p) != dir {
			errs = append(errs, fmt.Errorf("%s is not in %s; rossh only changes files there", p, dir))
			continue
		}
		if ok, err := tighten(p, false, 0o077, 0o600); err != nil {
			errs = append(errs, err)
		} else if ok {
			changed = append(changed, p)
		}
	}
	return changed, errors.Join(errs...)
}
