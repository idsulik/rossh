package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/rotation"
)

// accountDoc is one account in the JSON of git list and cloud list.
type accountDoc struct {
	core.AccountView
	Keys  []gitprov.Key `json:"keys"`
	Error string        `json:"error"`
	// Discovery (cloud accounts) is the outcome of the last VM discovery,
	// or null if there was none.
	Discovery *core.CloudStatus `json:"discovery,omitempty"`
}

func runGit(e *env, args []string) error {
	return runAccounts(e, args, false)
}

func runCloud(e *env, args []string) error {
	return runAccounts(e, args, true)
}

// runAccounts runs "git list|sync" or "cloud list|sync".
func runAccounts(e *env, args []string, isCloud bool) error {
	name := "git"
	if isCloud {
		name = "cloud"
	}
	cmd, _ := lookup(name)
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	fs := e.flags(cmd)
	var discover *bool
	account := new(string)
	switch sub {
	case "list":
		if isCloud {
			discover = fs.Bool("discover", false, "list the accounts' running VMs again first (they become hosts)")
		}
	case "sync":
		account = fs.String("account", "", "only this account (ID or name); default every account that holds the old key")
	case "":
		if len(args) > 0 {
			// rossh git -h
			if _, err := parse(cmd, fs, args); err != nil {
				return err
			}
		}
		return usagef(cmd, "give a subcommand: list or sync")
	default:
		return usagef(cmd, "unknown subcommand %q", sub)
	}
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if sub == "list" {
		if len(pos) > 0 {
			return usagef(cmd, "unexpected argument %q", pos[0])
		}
		if err := e.startCore(); err != nil {
			return err
		}
		return e.listAccounts(isCloud, discover != nil && *discover)
	}
	if len(pos) != 1 {
		return usagef(cmd, "give one job ID")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	return e.syncAccounts(isCloud, pos[0], *account)
}

func (e *env) listAccounts(isCloud, discover bool) error {
	if discover {
		e.say("Listing the VMs of the cloud accounts...")
		if _, err := e.core.DiscoverCloud(e.ctx); err != nil {
			return err
		}
	}
	views, err := e.core.ListAccounts()
	if err != nil {
		return err
	}
	keep := func(a accounts.Account) bool { return a.Provider.IsCloud() == isCloud }
	lists, err := e.core.AccountKeysOf(e.ctx, keep)
	if err != nil {
		return err
	}
	byID := map[string]core.AccountKeyList{}
	for _, l := range lists {
		byID[l.AccountID] = l
	}
	disc := map[string]core.CloudStatus{}
	if isCloud {
		ds, err := e.core.CloudDiscoveries()
		if err != nil {
			return err
		}
		for _, d := range ds {
			disc[d.AccountID] = d
		}
	}
	docs := []accountDoc{}
	failed := false
	for _, v := range views {
		if !keep(v.Account) {
			continue
		}
		l := byID[v.Account.ID]
		d := accountDoc{AccountView: v, Keys: nonNil(l.Keys), Error: l.Error}
		if st, ok := disc[v.Account.ID]; ok {
			d.Discovery = &st
		}
		if d.Error != "" {
			failed = true
		}
		docs = append(docs, d)
	}

	if e.opts.json {
		e.printJSON(map[string]any{"accounts": docs})
	} else {
		local := map[string]string{}
		if ks, err := e.core.ListKeys(); err == nil {
			for _, k := range ks {
				local[k.Fingerprint] = k.PrivatePath
			}
		}
		if len(docs) == 0 {
			e.out("No %s accounts. Add them in the app under Settings › Accounts.", map[bool]string{false: "Git hosting", true: "cloud"}[isCloud])
		}
		for i, d := range docs {
			if i > 0 {
				e.out("")
			}
			e.out("%s  %s (%s), token: %s", d.Account.ID, d.Account.Label(), d.Account.Provider.Label(), d.Token)
			if d.Discovery != nil {
				line := fmt.Sprintf("  VMs: %d, listed %s", d.Discovery.VMs, d.Discovery.DiscoveredAt.Local().Format("2006-01-02 15:04"))
				if d.Discovery.Error != "" {
					line += " - " + oneLine(d.Discovery.Error)
				}
				e.out("%s", line)
			}
			if d.Error != "" {
				e.out("  keys could not be listed: %s", oneLine(d.Error))
				continue
			}
			if len(d.Keys) == 0 {
				e.out("  no SSH keys")
			}
			for _, k := range d.Keys {
				mine := ""
				if p := local[k.Fingerprint]; p != "" {
					mine = "  (" + p + ")"
				}
				e.out("  %s  %s%s", k.Fingerprint, k.Title, mine)
			}
		}
	}
	if failed {
		return errPartial
	}
	return nil
}

// syncAccounts replaces a rotation's old key with the new one on the Git
// (or cloud) accounts that hold it, or on the one named by only.
func (e *env) syncAccounts(isCloud bool, jobID, only string) error {
	job, err := e.loadJob(jobID)
	if err != nil {
		return err
	}
	if isCloud {
		err = rotation.CheckCloudSync(job)
	} else {
		err = rotation.CheckGitSync(job)
	}
	if err != nil {
		return err
	}
	all, err := e.core.Accounts.List()
	if err != nil {
		return err
	}
	var accs []accounts.Account
	for _, a := range all {
		if a.Provider.IsCloud() == isCloud {
			accs = append(accs, a)
		}
	}
	kind := "Git hosting"
	if isCloud {
		kind = "cloud"
	}

	var targets []accounts.Account
	failed := false
	if only != "" {
		a, err := findAccount(accs, only)
		if err != nil {
			return fmt.Errorf("%w (a %s account)", err, kind)
		}
		targets = []accounts.Account{a}
	} else {
		ids := map[string]bool{}
		for _, a := range accs {
			ids[a.ID] = true
		}
		lists, err := e.core.AccountKeysOf(e.ctx, func(a accounts.Account) bool { return ids[a.ID] })
		if err != nil {
			return err
		}
		listed := map[string]core.AccountKeyList{}
		for _, l := range lists {
			listed[l.AccountID] = l
		}
		for _, a := range accs {
			if job.AccountIndex(a.ID) >= 0 {
				continue // updated by the rotation's own run
			}
			l := listed[a.ID]
			holds := slices.ContainsFunc(l.Keys, func(k gitprov.Key) bool { return k.Fingerprint == job.OldKey.Fingerprint })
			switch {
			case holds, isCloud && cloudRetry(job, a.ID):
				targets = append(targets, a)
			case l.Error != "":
				failed = true
				e.say("%s: keys could not be listed: %s", a.Label(), oneLine(l.Error))
			}
		}
	}

	var gitRecs []gitprov.Replacement
	var cloudRecs []cloud.Replacement
	if len(targets) == 0 {
		e.say("No %s account holds the old key %s.", kind, job.OldKey.Fingerprint)
	} else {
		names := make([]string, len(targets))
		for i, a := range targets {
			names[i] = a.Label()
		}
		q := fmt.Sprintf("Replace the old key with the new one on %d %s account(s): %s?", len(targets), kind, strings.Join(names, ", "))
		if isCloud {
			q += " Running VMs are not changed; only VMs created later get the new key."
		}
		if err := e.confirm(q); err != nil {
			return err
		}
		for _, a := range targets {
			var state, msg string
			var rerr error
			if isCloud {
				var rec cloud.Replacement
				rec, rerr = e.core.ReplaceOnCloudAccount(e.ctx, job.ID, a.ID)
				if rec.AccountID != "" {
					cloudRecs = append(cloudRecs, rec)
				}
				state, msg = string(rec.State), rec.Error
				if rerr == nil && rec.State != cloud.ReplaceDone {
					failed = true
				}
			} else {
				var rec gitprov.Replacement
				rec, rerr = e.core.ReplaceOnAccount(e.ctx, job.ID, a.ID)
				if rec.AccountID != "" {
					gitRecs = append(gitRecs, rec)
				}
				state, msg = string(rec.State), rec.Error
				if rerr == nil && rec.State != gitprov.ReplaceDone {
					failed = true
				}
			}
			if rerr != nil {
				failed = true
				e.say("%s: %v", a.Label(), rerr)
				if e.ctx.Err() != nil {
					break
				}
				continue
			}
			line := fmt.Sprintf("%s: %s", a.Label(), strings.ReplaceAll(state, "_", " "))
			if msg != "" {
				line += " - " + oneLine(msg)
			}
			e.say("%s", line)
		}
	}

	if j, err := e.core.Store.Load(job.ID); err == nil {
		job = j
	}
	if e.opts.json {
		doc := map[string]any{"job": job}
		if isCloud {
			doc["replacements"] = nonNil(cloudRecs)
		} else {
			doc["replacements"] = nonNil(gitRecs)
		}
		e.printJSON(doc)
	} else if len(targets) > 0 {
		printJob(e.stdout, job)
	}
	if e.ctx.Err() != nil {
		return e.ctx.Err()
	}
	if failed {
		return errPartial
	}
	return nil
}

// cloudRetry reports whether a cloud account has an unfinished replacement
// for job, which a new run completes even if the old key is no longer
// listed (an AWS region where the old key pair was deleted but the new key
// not imported).
func cloudRetry(job *rotation.Job, accountID string) bool {
	rec, ok := job.CloudReplacement(accountID)
	return ok && (rec.State == cloud.ReplacePartial || rec.State == cloud.ReplaceFailed)
}

// findAccount finds an account by ID, then by name.
func findAccount(accs []accounts.Account, name string) (accounts.Account, error) {
	for _, a := range accs {
		if a.ID == name {
			return a, nil
		}
	}
	var match []accounts.Account
	for _, a := range accs {
		if strings.EqualFold(a.Label(), name) {
			match = append(match, a)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		return accounts.Account{}, fmt.Errorf("account %q not found", name)
	}
	return accounts.Account{}, fmt.Errorf("%q names several accounts; use the ID", name)
}
