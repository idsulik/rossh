package app

import (
	"fmt"

	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/settings"
	"github.com/idsulik/rossh/internal/terminal"
)

// TerminalResult reports what OpenTerminal did.
type TerminalResult struct {
	// Launched reports whether a terminal was started. It is false in demo
	// mode, which only describes what it would do in Notice.
	Launched bool `json:"launched"`
	// Command is the ssh command run in the terminal.
	Command string `json:"command"`
	// Terminal names the terminal used.
	Terminal string `json:"terminal"`
	Notice   string `json:"notice"`
}

// OpenTerminal opens an interactive ssh session to a host in the terminal
// chosen in the settings (the system terminal by default). Config hosts
// open as "ssh <alias>", so the user's ssh_config, agent and ProxyJump
// apply; manual and cloud hosts as "ssh -p PORT [-i IDENTITY] [-J JUMP]
// USER@HOST".
// In demo mode nothing is launched.
func (a *App) OpenTerminal(hostID string) (TerminalResult, error) {
	b, _, err := a.backend()
	if err != nil {
		return TerminalResult{}, err
	}
	return b.openTerminal(hostID)
}

// TerminalOptions lists the terminals of this operating system that can be
// chosen in the settings, besides automatic and custom.
func (a *App) TerminalOptions() []terminal.Option {
	return nonNil(terminal.Options())
}

// checkTerminal reports whether s names a terminal rossh knows.
func checkTerminal(s settings.Settings) error {
	if !terminal.Known(s.Terminal) {
		return fmt.Errorf("unknown terminal %q", s.Terminal)
	}
	return nil
}

// terminalTarget describes host h for an ssh session (see
// core.TerminalTarget).
func terminalTarget(h inventory.Host, manual []inventory.ManualHost) (terminal.Target, error) {
	return core.TerminalTarget(h, manual)
}

// findHost returns the inventory host with the given ID.
func findHost(hosts []inventory.Host, id string) (inventory.Host, error) {
	return core.FindHost(hosts, id)
}
