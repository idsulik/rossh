package app

import (
	"fmt"
	"runtime"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/terminal"
)

// openTerminal in demo mode builds the ssh command a real launch would run
// and describes it; nothing is launched.
func (d *demoBackend) openTerminal(hostID string) (TerminalResult, error) {
	d.mu.Lock()
	hosts := d.inventoryLocked()
	var manual []inventory.ManualHost
	for _, dh := range d.hosts {
		if dh.manual != nil {
			manual = append(manual, *dh.manual)
		}
	}
	s := d.settings
	d.mu.Unlock()

	h, err := findHost(hosts, hostID)
	if err != nil {
		return TerminalResult{}, err
	}
	t, err := terminalTarget(h, manual)
	if err != nil {
		return TerminalResult{}, err
	}
	argv, err := terminal.SSHArgs(t)
	if err != nil {
		return TerminalResult{}, err
	}
	cmd := terminal.ShellJoin(argv)
	if runtime.GOOS == "windows" {
		cmd = terminal.WindowsJoin(argv)
	}
	name := terminal.Label(s.Terminal)
	return TerminalResult{
		Command:  cmd,
		Terminal: name,
		Notice:   fmt.Sprintf("Demo mode: rossh would open %s and run %s. Nothing was launched.", name, cmd),
	}, nil
}
