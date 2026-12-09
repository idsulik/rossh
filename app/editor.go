package app

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"

	"github.com/idsulik/rossh/internal/sshconfig"
)

// ConfigLocation is where a config host is defined: the file that holds its
// Host block (possibly an included file) and the line of the Host header.
// Line is 0 when the host has no Host block of its own and File is the root
// config.
type ConfigLocation struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// hostLocation finds the first Host block (not Match) whose patterns name
// alias literally. Without one, it points at the root config.
func hostLocation(cfg *sshconfig.Config, alias string) ConfigLocation {
	for _, b := range cfg.Blocks {
		if b.IsMatch {
			continue
		}
		if slices.Contains(b.Patterns, alias) {
			return ConfigLocation{File: b.File, Line: b.Line}
		}
	}
	return ConfigLocation{File: cfg.Root}
}

// editorCommand returns the command that opens file in the OS default text
// editor. The file is passed as a single argument; no shell is involved.
func editorCommand(file string) *exec.Cmd {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", "-t", file)
	case "windows":
		return exec.Command("notepad.exe", file)
	default:
		return exec.Command("xdg-open", file)
	}
}

// openInEditor opens file in the default text editor without waiting for
// the editor to exit.
func openInEditor(file string) error {
	if _, err := os.Stat(file); err != nil {
		return fmt.Errorf("open %s: %w", file, err)
	}
	cmd := editorCommand(file)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open %s in a text editor: %w", file, err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
