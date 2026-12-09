package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/terminal"
)

// manualIDPrefix starts the inventory ID of a manual host.
const manualIDPrefix = "manual:"

// TerminalTarget describes host h for an ssh session. manual holds the
// manual hosts as entered, so only an identity file the user set is passed
// with -i.
func TerminalTarget(h inventory.Host, manual []inventory.ManualHost) (terminal.Target, error) {
	switch h.Source {
	case inventory.SourceConfig:
		return terminal.Target{Alias: h.Alias, FromConfig: true}, nil
	case inventory.SourceManual:
		id := strings.TrimPrefix(h.ID, manualIDPrefix)
		for _, m := range manual {
			if m.ID != id {
				continue
			}
			t := terminal.Target{
				HostName: h.Config.HostName,
				User:     h.Config.User,
				Port:     h.Config.Port,
				Jump:     strings.Join(h.Config.ProxyJump, ","),
			}
			if m.IdentityFile != "" && len(h.Config.IdentityFiles) > 0 {
				t.Identity = h.Config.IdentityFiles[0]
			}
			return t, nil
		}
	case inventory.SourceCloud:
		// A discovered VM: its address, the account's user, port 22 and
		// the default identities.
		return terminal.Target{HostName: h.Config.HostName, User: h.Config.User, Port: h.Config.Port}, nil
	}
	return terminal.Target{}, fmt.Errorf("host %q not found", h.ID)
}

// FindHost returns the inventory host with the given ID.
func FindHost(hosts []inventory.Host, id string) (inventory.Host, error) {
	for _, h := range hosts {
		if h.ID == id {
			return h, nil
		}
	}
	if id == "" {
		return inventory.Host{}, errors.New("no host selected")
	}
	return inventory.Host{}, fmt.Errorf("host %q not found", id)
}

// SameServer returns the host with this ID and every other alias of the
// same server, in inventory order (the original first).
func SameServer(hosts []inventory.Host, id string) ([]inventory.Host, error) {
	h, err := FindHost(hosts, id)
	if err != nil {
		return nil, err
	}
	orig := h.DuplicateOf
	if orig == "" {
		orig = h.ID
	}
	var group []inventory.Host
	for _, x := range hosts {
		if x.ID == orig || x.DuplicateOf == orig {
			group = append(group, x)
		}
	}
	return group, nil
}

// SSHCommand returns the ssh command (an argument vector starting with
// "ssh") that opens an interactive session to the host with this ID.
func (c *Core) SSHCommand(hostID string) ([]string, error) {
	hosts, err := c.ListHosts()
	if err != nil {
		return nil, err
	}
	h, err := FindHost(hosts, hostID)
	if err != nil {
		return nil, err
	}
	manual, err := c.Manual.List()
	if err != nil {
		return nil, err
	}
	t, err := TerminalTarget(h, manual)
	if err != nil {
		return nil, err
	}
	return terminal.SSHArgs(t)
}

// OpenTerminal opens an ssh session to the host with this ID in the
// terminal chosen in the settings, and returns what it launched.
func (c *Core) OpenTerminal(hostID string) (terminal.Launch, error) {
	argv, err := c.SSHCommand(hostID)
	if err != nil {
		return terminal.Launch{}, err
	}
	s, err := c.Settings.Load()
	if err != nil {
		return terminal.Launch{}, err
	}
	l, err := terminal.Prepare(s.Terminal, s.TerminalTemplate, argv)
	if err != nil {
		return terminal.Launch{}, err
	}
	if err := terminal.Start(l); err != nil {
		return terminal.Launch{}, err
	}
	return l, nil
}
