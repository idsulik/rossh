// Package terminal opens an interactive ssh session to a host in the user's
// terminal emulator.
//
// The ssh command is built as an argument vector and handed to the terminal
// without a shell wherever the terminal accepts one. Where a terminal takes
// a single command string instead (macOS Terminal and iTerm2 through
// AppleScript, or a custom template that embeds {ssh} in a larger word),
// every argument is quoted for the syntax that reads it. Unlike the rest of
// rossh this package does run the system ssh: the session belongs to the
// user, with their own config, agent and ProxyJump.
package terminal

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// Terminal IDs, as stored in the settings.
const (
	Auto             = "auto"
	Custom           = "custom"
	MacTerminal      = "terminal"
	ITerm2           = "iterm2"
	WindowsTerminal  = "windows-terminal"
	WindowsConsole   = "console"
	GnomeTerminal    = "gnome-terminal"
	Konsole          = "konsole"
	XTerm            = "xterm"
	XTerminalEmu     = "x-terminal-emulator"
	placeholder      = "{ssh}"
	iTermAppPath     = "/Applications/iTerm.app"
	osascript        = "/usr/bin/osascript"
	defaultSSHBinary = "ssh"
)

// ErrNoSSH is returned when no OpenSSH client is installed.
var ErrNoSSH = errors.New("no OpenSSH client (ssh) was found")

// Target is the host to open a session to.
type Target struct {
	// Alias is the ssh_config alias. When FromConfig is set, the session
	// is simply "ssh <alias>", so the user's config applies in full.
	Alias      string
	FromConfig bool
	// HostName, User, Port, Identity and Jump describe a host that is not
	// in ssh_config: "ssh -p PORT [-i IDENTITY] [-J JUMP] [USER@]HOST".
	HostName string
	User     string
	Port     int
	Identity string
	// Jump is the ProxyJump value: hops separated by commas.
	Jump string
}

// SSHArgs returns the ssh command for t as an argument vector starting with
// "ssh". It refuses values that contain control characters, and a
// destination starting with "-" that ssh would read as an option.
func SSHArgs(t Target) ([]string, error) {
	for _, v := range []string{t.Alias, t.HostName, t.User, t.Identity, t.Jump} {
		if strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, errors.New("the host settings contain control characters")
		}
	}
	argv := []string{defaultSSHBinary}
	var dest string
	if t.FromConfig {
		dest = t.Alias
	} else {
		if t.HostName == "" {
			return nil, errors.New("the host has no host name")
		}
		port := t.Port
		if port <= 0 {
			port = 22
		}
		argv = append(argv, "-p", strconv.Itoa(port))
		if t.Identity != "" {
			argv = append(argv, "-i", t.Identity)
		}
		if t.Jump != "" {
			argv = append(argv, "-J", t.Jump)
		}
		dest = t.HostName
		if t.User != "" {
			dest = t.User + "@" + t.HostName
		}
	}
	if dest == "" {
		return nil, errors.New("the host has no name")
	}
	if strings.HasPrefix(dest, "-") {
		return nil, fmt.Errorf("%q starts with a hyphen, which ssh would read as an option", dest)
	}
	return append(argv, dest), nil
}

// Option is a terminal the user can choose in the settings.
type Option struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Available reports whether the terminal was found on this computer.
	Available bool `json:"available"`
}

var labels = map[string]string{
	MacTerminal:     "Terminal",
	ITerm2:          "iTerm2",
	WindowsTerminal: "Windows Terminal",
	WindowsConsole:  "Command window",
	GnomeTerminal:   "GNOME Terminal",
	Konsole:         "Konsole",
	XTerm:           "xterm",
	XTerminalEmu:    "System default (x-terminal-emulator)",
}

// osTerminals lists the named terminals of an operating system, in the
// order Auto tries them (except on Linux, where $TERMINAL comes first).
func osTerminals(goos string) []string {
	switch goos {
	case "darwin":
		return []string{MacTerminal, ITerm2}
	case "windows":
		return []string{WindowsTerminal, WindowsConsole}
	default:
		return []string{XTerminalEmu, GnomeTerminal, Konsole, XTerm}
	}
}

// Known reports whether id names a terminal on any operating system, or is
// Auto or Custom. Settings are checked with it, so a settings file stays
// valid when moved between systems.
func Known(id string) bool {
	if id == Auto || id == Custom {
		return true
	}
	_, ok := labels[id]
	return ok
}

// Options lists the named terminals of this operating system and whether
// each is installed.
func Options() []Option {
	var out []Option
	for _, id := range osTerminals(runtime.GOOS) {
		out = append(out, Option{ID: id, Label: labels[id], Available: available(id)})
	}
	return out
}

// Label names a terminal ID for display.
func Label(id string) string {
	switch id {
	case Auto:
		return "the system terminal"
	case Custom:
		return "your custom terminal"
	}
	if l, ok := labels[id]; ok {
		return l
	}
	return id
}

// available reports whether a named terminal is installed.
func available(id string) bool {
	switch id {
	case MacTerminal:
		return true
	case ITerm2:
		_, err := os.Stat(iTermAppPath)
		return err == nil
	case WindowsConsole:
		return true
	case WindowsTerminal:
		_, err := exec.LookPath("wt.exe")
		return err == nil
	default:
		_, err := exec.LookPath(id)
		return err == nil
	}
}

// Launch is a prepared terminal launch.
type Launch struct {
	// Argv is the process to start; it is started directly, never through
	// a shell.
	Argv []string
	// Terminal is the ID of the terminal used.
	Terminal string
	// Display is the ssh command as the user would type it.
	Display string
	// NewConsole asks for a new console window (the Windows command
	// window, where Argv is ssh itself).
	NewConsole bool
}

// Prepare chooses the terminal (terminal is a terminal ID, Auto or Custom;
// template is the Custom command) and builds the launch of sshArgv, an
// argument vector from SSHArgs. ssh must be installed.
func Prepare(terminal, template string, sshArgv []string) (Launch, error) {
	if len(sshArgv) == 0 {
		return Launch{}, errors.New("no ssh command")
	}
	if terminal != "" && terminal != Auto && terminal != Custom {
		if !slices.Contains(osTerminals(runtime.GOOS), terminal) || !available(terminal) {
			return Launch{}, fmt.Errorf("%s was not found on this computer; choose another terminal in Settings", Label(terminal))
		}
	}
	sshPath, err := findSSH()
	if err != nil {
		return Launch{}, err
	}
	return build(runtime.GOOS, terminal, template, sshArgv, sshPath)
}

// build is Prepare for goos with ssh at sshPath.
func build(goos, terminal, template string, sshArgv []string, sshPath string) (Launch, error) {
	l := Launch{Display: ShellJoin(sshArgv)}
	if goos == "windows" {
		l.Display = WindowsJoin(sshArgv)
	}
	// Run the resolved binary where the argument vector is used directly.
	direct := append([]string{sshPath}, sshArgv[1:]...)

	id := terminal
	if id == "" || id == Auto {
		id = autoTerminal(goos)
	}
	l.Terminal = id

	switch id {
	case Custom:
		argv, err := expandTemplate(template, direct, goos == "windows")
		if err != nil {
			return Launch{}, err
		}
		l.Argv = argv
	case MacTerminal:
		// Terminal runs the text in the user's login shell, so the command
		// is quoted for the shell and then for AppleScript.
		l.Argv = []string{osascript,
			"-e", `tell application "Terminal"`,
			"-e", "activate",
			"-e", "do script " + AppleScriptString(ShellJoin(sshArgv)),
			"-e", "end tell",
		}
	case ITerm2:
		l.Argv = []string{osascript,
			"-e", `tell application "iTerm"`,
			"-e", "activate",
			"-e", "set w to (create window with default profile)",
			"-e", "tell current session of w to write text " + AppleScriptString(ShellJoin(sshArgv)),
			"-e", "end tell",
		}
	case WindowsTerminal:
		// wt.exe reads ";" as a separator between its own commands, so it
		// is escaped in every argument; "--" ends wt's own options.
		argv := []string{"wt.exe", "new-tab", "--"}
		for _, a := range direct {
			argv = append(argv, strings.ReplaceAll(a, ";", `\;`))
		}
		l.Argv = argv
	case WindowsConsole:
		l.Argv, l.NewConsole = direct, true
	case GnomeTerminal:
		l.Argv = append([]string{"gnome-terminal", "--"}, direct...)
	case Konsole, XTerm, XTerminalEmu:
		l.Argv = append([]string{id, "-e"}, direct...)
	default:
		if strings.HasPrefix(id, "env:") {
			// $TERMINAL, found by autoTerminal.
			l.Terminal = Auto
			l.Argv = append([]string{strings.TrimPrefix(id, "env:"), "-e"}, direct...)
			break
		}
		return Launch{}, fmt.Errorf("the terminal %q is not available on this system; choose another one in Settings", Label(id))
	}
	return l, nil
}

// autoTerminal picks the terminal for Auto.
func autoTerminal(goos string) string {
	switch goos {
	case "darwin":
		return MacTerminal
	case "windows":
		if available(WindowsTerminal) {
			return WindowsTerminal
		}
		return WindowsConsole
	}
	if t := strings.TrimSpace(os.Getenv("TERMINAL")); t != "" {
		if p, err := exec.LookPath(t); err == nil {
			return "env:" + p
		}
	}
	for _, id := range osTerminals(goos) {
		if available(id) {
			return id
		}
	}
	return XTerm
}

// expandTemplate splits a custom template into an argument vector and puts
// the ssh command in place of {ssh}: an unquoted word that is exactly {ssh}
// becomes the ssh arguments themselves; inside a quoted or larger word,
// {ssh} becomes the quoted command line (POSIX shell quoting, or the C
// runtime's on Windows), for a program such as "sh -c" that splits it.
func expandTemplate(template string, sshArgv []string, windows bool) ([]string, error) {
	if !strings.Contains(template, placeholder) {
		return nil, fmt.Errorf("the terminal command must contain %s", placeholder)
	}
	words, err := splitWords(template, !windows)
	if err != nil {
		return nil, err
	}
	joined := ShellJoin(sshArgv)
	if windows {
		joined = WindowsJoin(sshArgv)
	}
	var argv []string
	for _, w := range words {
		switch {
		case w.text == placeholder && !w.quoted:
			argv = append(argv, sshArgv...)
		case strings.Contains(w.text, placeholder):
			argv = append(argv, strings.ReplaceAll(w.text, placeholder, joined))
		default:
			argv = append(argv, w.text)
		}
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New("the terminal command is empty")
	}
	return argv, nil
}

// findSSH locates the OpenSSH client.
func findSSH() (string, error) {
	if p, err := exec.LookPath(defaultSSHBinary); err == nil {
		return p, nil
	}
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		p := filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
		return "", fmt.Errorf("%w. Install it in Settings > System > Optional features > OpenSSH Client, then try again", ErrNoSSH)
	}
	return "", fmt.Errorf("%w. Install the OpenSSH client with your package manager, then try again", ErrNoSSH)
}

// Start launches l without waiting for the terminal to exit.
func Start(l Launch) error {
	if len(l.Argv) == 0 {
		return errors.New("nothing to launch")
	}
	cmd := exec.Command(l.Argv[0], l.Argv[1:]...)
	if l.NewConsole {
		newConsole(cmd)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("open %s: %w", Label(l.Terminal), err)
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
