//go:build !unix && !windows

package appdata

import "os"

// tryLockFile does nothing where rossh has no file locks: only the
// in-process locks apply.
func tryLockFile(*os.File) error { return nil }

func unlockFile(*os.File) {}
