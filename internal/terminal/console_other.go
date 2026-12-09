//go:build !windows

package terminal

import "os/exec"

// newConsole only matters on Windows.
func newConsole(*exec.Cmd) {}
