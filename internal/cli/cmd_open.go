package cli

import (
	"runtime"

	"github.com/idsulik/rossh/internal/terminal"
)

func runOpen(e *env, args []string) error {
	cmd, _ := lookup("open")
	fs := e.flags(cmd)
	print := fs.Bool("print", false, "print the ssh command instead of opening a terminal")
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef(cmd, "give one host (alias or ID)")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	hosts, err := e.core.ListHosts()
	if err != nil {
		return err
	}
	h, err := resolveHost(hosts, pos[0])
	if err != nil {
		return err
	}
	argv, err := e.core.SSHCommand(h.ID)
	if err != nil {
		return err
	}
	doc := map[string]any{"command": argv, "display": joinCommand(argv), "launched": false, "terminal": ""}
	if *print {
		if e.opts.json {
			e.printJSON(doc)
		} else {
			e.out("%s", doc["display"])
		}
		return nil
	}
	l, err := e.core.OpenTerminal(h.ID)
	if err != nil {
		return err
	}
	doc["launched"], doc["terminal"] = true, terminal.Label(l.Terminal)
	if e.opts.json {
		e.printJSON(doc)
	} else {
		e.out("Opened %s in %s.", doc["display"], doc["terminal"])
	}
	return nil
}

// joinCommand quotes argv for this system's shell.
func joinCommand(argv []string) string {
	if runtime.GOOS == "windows" {
		return terminal.WindowsJoin(argv)
	}
	return terminal.ShellJoin(argv)
}
