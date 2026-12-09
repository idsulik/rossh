package cli

import (
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/health"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/settings"
)

func runHosts(e *env, args []string) error {
	cmd, _ := lookup("hosts")
	fs := e.flags(cmd)
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if err := e.startCore(); err != nil {
		return err
	}
	hosts, err := e.core.ListHosts()
	if err != nil {
		return err
	}
	if e.opts.json {
		e.printJSON(map[string]any{"hosts": nonNil(hosts)})
		return nil
	}
	if len(hosts) == 0 {
		e.out("No hosts. Add Host blocks to ~/.ssh/config, or add hosts in the app.")
		return nil
	}
	tw := table(e.stdout, "ALIAS\tID\tSOURCE\tLOGIN\tNOTE")
	for _, h := range hosts {
		note := ""
		if h.DuplicateOf != "" {
			note = "same server as " + h.DuplicateOf
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.Alias, h.ID, h.Source, login(h), note)
	}
	return tw.Flush()
}

// login describes how rossh logs in to h: user@host:port.
func login(h inventory.Host) string {
	s := h.Config.HostName
	if h.Config.User != "" {
		s = h.Config.User + "@" + s
	}
	if h.Config.Port != 0 && h.Config.Port != 22 {
		s += fmt.Sprintf(":%d", h.Config.Port)
	}
	if len(h.Config.ProxyJump) > 0 {
		s += " via " + strings.Join(h.Config.ProxyJump, ",")
	}
	return s
}

func runKeys(e *env, args []string) error {
	cmd, _ := lookup("keys")
	fs := e.flags(cmd)
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if err := e.startCore(); err != nil {
		return err
	}
	ks, err := e.core.ListKeys()
	if err != nil {
		return err
	}
	if e.opts.json {
		e.printJSON(map[string]any{"keys": nonNil(ks)})
		return nil
	}
	if len(ks) == 0 {
		e.out("No private keys in %s.", e.core.SSHDir)
		return nil
	}
	tw := table(e.stdout, "PATH\tTYPE\tFINGERPRINT\tAGE\tPASSPHRASE\tCOMMENT")
	for _, k := range ks {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.PrivatePath, keyType(k), k.Fingerprint, age(k.ModTime), yesNo(k.Encrypted), k.Comment)
	}
	return tw.Flush()
}

func keyType(k keys.LocalKey) string {
	if k.Bits > 0 && k.Type != keys.KeyEd25519 {
		return fmt.Sprintf("%s %d", k.Type, k.Bits)
	}
	return string(k.Type)
}

func age(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	switch {
	case d >= 365*24*time.Hour:
		return fmt.Sprintf("%dy", int(d.Hours()/24/365))
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
	return "today"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// probeHosts probes the hosts named in list (comma-separated aliases or
// IDs; every host if empty) and returns the matrix and the inventory.
func (e *env) probeHosts(list string) (probe.Matrix, []inventory.Host, error) {
	all, err := e.core.ListHosts()
	if err != nil {
		return probe.Matrix{}, nil, err
	}
	var sel func([]inventory.Host) ([]inventory.Host, error)
	if strings.TrimSpace(list) != "" {
		sel = func(hs []inventory.Host) ([]inventory.Host, error) { return resolveHosts(hs, list) }
	}
	run, err := e.core.Probe(0, sel)
	if err != nil {
		return probe.Matrix{}, nil, err
	}
	n := len(all)
	if sel != nil {
		picked, _ := sel(all)
		n = len(picked)
	}
	if n == 0 {
		return probe.Matrix{}, all, nil
	}
	e.say("Probing %d host(s)...", n)
	m := run(e.ctx, nil)
	if err := e.ctx.Err(); err != nil {
		return m, all, err
	}
	return m, all, nil
}

func runProbe(e *env, args []string) error {
	cmd, _ := lookup("probe")
	fs := e.flags(cmd)
	hostList := fs.String("hosts", "", "comma-separated hosts (aliases or IDs) to probe; default all")
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if err := e.startCore(); err != nil {
		return err
	}
	m, hosts, err := e.probeHosts(*hostList)
	if err != nil {
		return err
	}
	m.Keys, m.Hosts = nonNil(m.Keys), nonNil(m.Hosts)
	failed := false
	for _, r := range m.Hosts {
		if !r.Reachable || r.Error != "" {
			failed = true
		}
	}
	if e.opts.json {
		e.printJSON(m)
	} else {
		keyPath := map[string]string{}
		for _, k := range m.Keys {
			keyPath[k.Fingerprint] = k.PrivatePath
		}
		alias := map[string]string{}
		for _, h := range hosts {
			alias[h.ID] = h.Alias
		}
		tw := table(e.stdout, "HOST\tSTATUS\tLOGGED IN WITH\tLOCAL KEYS\tOTHER KEYS")
		for _, r := range m.Hosts {
			status := "ok"
			switch {
			case r.Error != "":
				status = "error: " + oneLine(r.Error)
			case r.Unsupported != "":
				status = "unsupported: " + oneLine(r.Unsupported)
			}
			with := keyPath[r.AuthedWith]
			if with == "" {
				with = r.AuthedWith
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\n", alias[r.HostID], status, with, len(r.TrustedLocal), r.UnknownKeys)
		}
		tw.Flush()
	}
	if failed {
		return errPartial
	}
	return nil
}

func runAudit(e *env, args []string) error {
	cmd, _ := lookup("audit")
	fs := e.flags(cmd)
	hostList := fs.String("hosts", "", "comma-separated hosts (aliases or IDs) to audit; default all")
	unknownOnly := fs.Bool("unknown", false, "list only keys rossh does not know")
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if err := e.startCore(); err != nil {
		return err
	}
	m, hosts, err := e.probeHosts(*hostList)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*hostList) != "" {
		if hosts, err = resolveHosts(hosts, *hostList); err != nil {
			return err
		}
	}
	jobs, err := e.core.Store.List()
	if err != nil {
		return err
	}
	results := map[string]probe.HostResult{}
	for _, r := range m.Hosts {
		results[r.HostID] = r
	}
	rep := core.BuildAudit(hosts, results, m.Keys, jobs)
	rep.ProbedAt = time.Now().UTC()
	if *unknownOnly {
		kept := rep.Keys[:0]
		for _, k := range rep.Keys {
			if k.Class == core.AuditUnknown {
				kept = append(kept, k)
			}
		}
		rep.Keys = kept
	}
	if e.opts.json {
		e.printJSON(rep)
		if len(rep.Unread) > 0 {
			return errPartial
		}
		return nil
	}
	if len(rep.Keys) == 0 {
		e.out("No keys found (%d host(s) read).", rep.Scanned)
	}
	for _, k := range rep.Keys {
		who := "unknown"
		switch k.Class {
		case core.AuditYours:
			who = "yours: " + k.LocalPath
		case core.AuditYoursElsewhere:
			who = "yours, not on this machine (was " + k.FormerPath + ")"
		}
		bits := ""
		if k.Bits > 0 {
			bits = fmt.Sprintf(" %d", k.Bits)
		}
		e.out("%s  %s%s  %s", k.Fingerprint, k.Type, bits, who)
		if len(k.Comments) > 0 {
			e.out("    comment: %s", strings.Join(k.Comments, ", "))
		}
		if len(k.Options) > 0 {
			e.out("    options: %s", strings.Join(k.Options, " | "))
		}
		aliases := make([]string, 0, len(k.Hosts))
		for _, h := range k.Hosts {
			aliases = append(aliases, h.Alias)
		}
		e.out("    on %d host(s): %s", len(k.Hosts), strings.Join(aliases, ", "))
	}
	if len(rep.Unread) > 0 {
		e.out("")
		e.out("Not read:")
		for _, u := range rep.Unread {
			e.out("  %s: %s", u.Alias, oneLine(u.Reason))
		}
		return errPartial
	}
	return nil
}

func runHealth(e *env, args []string) error {
	cmd, _ := lookup("health")
	fs := e.flags(cmd)
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if err := e.startCore(); err != nil {
		return err
	}
	s, err := e.core.Settings.Load()
	if err != nil {
		s = settings.Defaults()
	}
	findings, err := e.core.KeyHealth(time.Now(), s.ReminderThreshold())
	if err != nil {
		return err
	}
	if e.opts.json {
		e.printJSON(map[string]any{
			"findings":          nonNil(findings),
			"reminderDays":      s.ReminderDays,
			"canFixPermissions": health.PermissionChecks(),
		})
		return nil
	}
	if len(findings) == 0 {
		e.out("No problems found.")
		return nil
	}
	tw := table(e.stdout, "SEVERITY\tKEY\tFINDING")
	for _, f := range findings {
		k := f.KeyPath
		if k == "" {
			k = e.core.SSHDir
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", f.Severity, k, f.Message)
	}
	return tw.Flush()
}

// noArgs parses flags and refuses positional arguments.
func noArgs(cmd command, fs *flag.FlagSet, args []string) error {
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 0 {
		return usagef(cmd, "unexpected argument %q", pos[0])
	}
	return nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// resolveHosts returns the hosts named in list, comma-separated aliases or
// IDs, in the order given.
func resolveHosts(hosts []inventory.Host, list string) ([]inventory.Host, error) {
	var out []inventory.Host
	seen := map[string]bool{}
	for _, name := range strings.Split(list, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		h, err := resolveHost(hosts, name)
		if err != nil {
			return nil, err
		}
		if !seen[h.ID] {
			seen[h.ID] = true
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no hosts given")
	}
	return out, nil
}

// resolveHost finds a host by ID, then by alias.
func resolveHost(hosts []inventory.Host, name string) (inventory.Host, error) {
	for _, h := range hosts {
		if h.ID == name {
			return h, nil
		}
	}
	var match []inventory.Host
	for _, h := range hosts {
		if h.Alias == name {
			match = append(match, h)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		return inventory.Host{}, fmt.Errorf("host %q not found; see rossh hosts", name)
	}
	ids := make([]string, len(match))
	for i, h := range match {
		ids[i] = h.ID
	}
	return inventory.Host{}, fmt.Errorf("%q names several hosts (%s); use the ID", name, strings.Join(ids, ", "))
}
