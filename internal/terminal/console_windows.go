//go:build windows

package terminal

import (
	"os/exec"
	"syscall"
)

// createNewConsole is CREATE_NEW_CONSOLE: the process gets its own console
// window, as with "start" in cmd.exe, but without a shell parsing the
// arguments.
const createNewConsole = 0x00000010

func newConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewConsole}
}
