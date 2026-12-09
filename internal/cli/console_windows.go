//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// attachParentProcess is ATTACH_PARENT_PROCESS ((DWORD)-1).
const attachParentProcess = ^uint32(0)

var procAttachConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("AttachConsole")

// AttachConsole connects the command line to the console of the terminal
// that started rossh. Release builds use the Windows GUI subsystem, so they
// start without a console of their own and their output would be lost.
// Standard handles that are already redirected (to a file or a pipe) are
// kept. It does nothing when rossh already has a console or its parent has
// none.
//
// Limitation: cmd.exe and PowerShell do not wait for a GUI-subsystem
// program, so the shell prompt may come back before rossh's output ends.
// Use "start /wait rossh ..." in cmd.exe or "rossh ... | Out-Host" in
// PowerShell to wait for it.
func AttachConsole() {
	if r, _, _ := procAttachConsole.Call(uintptr(attachParentProcess)); r == 0 {
		return // already has a console, or the parent has none
	}
	if !validStd(windows.STD_OUTPUT_HANDLE) || !validStd(windows.STD_ERROR_HANDLE) {
		if out, err := os.OpenFile("CONOUT$", os.O_RDWR, 0); err == nil {
			if !validStd(windows.STD_OUTPUT_HANDLE) {
				os.Stdout = out
				_ = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(out.Fd()))
			}
			if !validStd(windows.STD_ERROR_HANDLE) {
				os.Stderr = out
				_ = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(out.Fd()))
			}
		}
	}
	if !validStd(windows.STD_INPUT_HANDLE) {
		if in, err := os.OpenFile("CONIN$", os.O_RDWR, 0); err == nil {
			os.Stdin = in
			_ = windows.SetStdHandle(windows.STD_INPUT_HANDLE, windows.Handle(in.Fd()))
		}
	}
}

// validStd reports whether a standard handle refers to something (a
// console, file or pipe).
func validStd(which uint32) bool {
	h, err := windows.GetStdHandle(which)
	if err != nil || h == 0 || h == windows.InvalidHandle {
		return false
	}
	t, err := windows.GetFileType(h)
	return err == nil && t != windows.FILE_TYPE_UNKNOWN
}
