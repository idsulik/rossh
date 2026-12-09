package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

func runRotate(e *env, args []string) error {
	cmd, _ := lookup("rotate")
	fs := e.flags(cmd)
	keyPath := fs.String("key", "", "the private key to rotate (required)")
	hostList := fs.String("hosts", "", "comma-separated hosts (aliases or IDs); default every host whose authorized_keys holds the key")
	accountList := fs.String("accounts", "", "comma-separated Git hosting and cloud accounts (names or IDs) to update in the run, or none; default every account whose key list holds the key")
	newType := fs.String("type", "ed25519", "type of the new key: ed25519, rsa or ecdsa")
	bits := fs.Int("bits", 0, "size of a new RSA or ECDSA key (default: rossh's default for the type)")
	dryRun := fs.Bool("dry-run", false, "show what would change, without changing anything")
	reason := fs.String("reason", "", "why the key is rotated; recorded in the job only")
	passStdin := fs.Bool("new-passphrase-stdin", false, "encrypt the new key with the passphrase on the first line of stdin")
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if *keyPath == "" {
		return usagef(cmd, "--key is required")
	}
	kt := keys.KeyType(strings.ToLower(strings.TrimSpace(*newType)))
	switch kt {
	case keys.KeyEd25519, keys.KeyRSA, keys.KeyECDSA:
	default:
		return usagef(cmd, "--type must be ed25519, rsa or ecdsa")
	}
	if *dryRun && *passStdin {
		return usagef(cmd, "--new-passphrase-stdin is not used with --dry-run")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	abs, err := filepath.Abs(*keyPath)
	if err != nil {
		return fmt.Errorf("resolve key path: %w", err)
	}
	e.markRotated(abs)

	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	all, err := inv.Hosts()
	if err != nil {
		return err
	}
	var selected []inventory.Host
	var m probe.Matrix
	probed := false
	if strings.TrimSpace(*hostList) != "" {
		if selected, err = resolveHosts(all, *hostList); err != nil {
			return err
		}
	} else {
		fp, err := e.localFingerprint(abs)
		if err != nil {
			return err
		}
		if m, _, err = e.probeHosts(""); err != nil {
			return err
		}
		probed = true
		selected = trustingHosts(all, m, fp)
	}
	accs, err := e.rotationAccounts(abs, *accountList)
	if err != nil {
		return err
	}
	if len(selected) == 0 && len(accs) == 0 {
		if strings.TrimSpace(*hostList) != "" {
			return errors.New("no hosts or accounts selected")
		}
		return fmt.Errorf("neither a host's authorized_keys nor an account's key list holds %s; name the hosts with --hosts", abs)
	}
	req := rotation.StartRequest{
		KeyPath:    abs,
		HostIDs:    hostIDs(selected),
		AccountIDs: planIDs(accs),
		NewType:    kt,
		Bits:       *bits,
		Reason:     *reason,
	}
	if req.Reason == "" {
		req.Reason = "Rotated from the command line"
	}

	if *dryRun {
		if !probed && len(req.HostIDs) > 0 {
			if m, _, err = e.probeHosts(strings.Join(req.HostIDs, ",")); err != nil {
				return err
			}
		}
		if len(m.Keys) == 0 {
			// No host was probed (an accounts-only rotation): the preview
			// still needs the local keys.
			if m.Keys, err = e.core.ListKeys(); err != nil {
				return err
			}
		}
		p, err := e.core.Preview(e.ctx, req, m)
		if err != nil {
			return err
		}
		p.ReadAt = time.Now().UTC()
		if e.opts.json {
			e.printJSON(map[string]any{"preview": p})
		} else {
			printPreview(e, p)
		}
		return nil
	}

	q := fmt.Sprintf("Rotate %s on %d host(s): %s", abs, len(selected), aliases(selected))
	if len(accs) > 0 {
		q += fmt.Sprintf(", and on %d account(s): %s", len(accs), planNames(accs))
	}
	if err := e.confirm(q + "?"); err != nil {
		return err
	}
	if *passStdin {
		if req.Passphrase, err = e.readNewPassphrase(); err != nil {
			return err
		}
	}
	job, err := e.core.Engine(inv).Start(e.ctx, req)
	if job == nil {
		if err == nil {
			err = errors.New("the rotation ended without a job")
		}
		return err
	}
	if err != nil {
		printJob(e.stderr, job)
		return err
	}
	return e.jobResult(job)
}

// rotationAccounts selects the accounts a rotation of the key at path
// updates. list is the --accounts flag: "none" selects none, names or IDs
// select those accounts (Start checks them), and "" every account whose
// fresh listing holds the key. Accounts whose listing fails are reported
// and not selected by default.
func (e *env) rotationAccounts(path, list string) ([]rotation.AccountPlan, error) {
	list = strings.TrimSpace(list)
	if strings.EqualFold(list, "none") {
		return nil, nil
	}
	all, err := e.core.Accounts.List()
	if err != nil {
		return nil, err
	}
	if list != "" {
		var out []rotation.AccountPlan
		for name := range strings.SplitSeq(list, ",") {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			a, err := findAccount(all, name)
			if err != nil {
				return nil, err
			}
			if !slices.ContainsFunc(out, func(p rotation.AccountPlan) bool { return p.AccountID == a.ID }) {
				out = append(out, rotation.AccountPlan{AccountID: a.ID, Name: a.Label(), Provider: a.Provider})
			}
		}
		return out, nil
	}
	if len(all) == 0 {
		return nil, nil
	}
	e.say("Listing the keys of %d account(s)...", len(all))
	plans, err := e.core.RotationAccounts(e.ctx, path)
	if err != nil {
		return nil, err
	}
	var out []rotation.AccountPlan
	for _, p := range plans {
		switch {
		case p.Selectable:
			out = append(out, p)
		case p.Status == rotation.AccountUnknown:
			e.say("Warning: %s is not selected: %s", p.Name, oneLine(p.Reason))
		}
	}
	return out, nil
}

func planIDs(ps []rotation.AccountPlan) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.AccountID)
	}
	return out
}

func planNames(ps []rotation.AccountPlan) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.Name
	}
	return strings.Join(out, ", ")
}

// localFingerprint returns the fingerprint of the local key at path.
func (e *env) localFingerprint(path string) (string, error) {
	ks, err := e.core.ListKeys()
	if err != nil {
		return "", err
	}
	for _, k := range ks {
		if filepath.Clean(k.PrivatePath) == path {
			if k.Fingerprint == "" {
				return "", fmt.Errorf("the public key of %s cannot be read", path)
			}
			return k.Fingerprint, nil
		}
	}
	return "", fmt.Errorf("%s is not a private key in %s; name the hosts with --hosts", path, e.core.SSHDir)
}

// trustingHosts returns the hosts whose authorized_keys holds the key fp
// and can be rotated: not another alias of a listed server, not
// unsupported. This is the app's default selection.
func trustingHosts(all []inventory.Host, m probe.Matrix, fp string) []inventory.Host {
	res := map[string]probe.HostResult{}
	for _, r := range m.Hosts {
		res[r.HostID] = r
	}
	var out []inventory.Host
	for _, h := range all {
		r, ok := res[h.ID]
		if !ok || h.DuplicateOf != "" || r.Unsupported != "" || !slices.Contains(r.TrustedLocal, fp) {
			continue
		}
		out = append(out, h)
	}
	return out
}

func hostIDs(hs []inventory.Host) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.ID
	}
	return out
}

func aliases(hs []inventory.Host) string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.Alias
	}
	return strings.Join(out, ", ")
}

func printPreview(e *env, p rotation.Preview) {
	e.out("Dry run: nothing was changed. Based on the state read at %s; a real rotation reads every file again.", p.ReadAt.Local().Format(time.DateTime))
	e.out("Key %s (%s, %s) -> new %s key", p.KeyPath, p.OldType, p.OldFingerprint, p.NewType)
	for _, h := range p.Hosts {
		e.out("")
		line := fmt.Sprintf("%s: %s", h.Alias, h.Outcome)
		if h.Reason != "" {
			line += " - " + oneLine(h.Reason)
		}
		e.out("%s (+%d -%d)", line, h.Added, h.Removed)
		for _, l := range h.Lines {
			mark := " "
			switch l.Kind {
			case rotation.PreviewAdd:
				mark = "+"
			case rotation.PreviewRemove:
				mark = "-"
			}
			e.out("  %s %s", mark, l.Text)
		}
	}
	for _, a := range p.Accounts {
		e.out("")
		switch {
		case a.Selected && a.Selectable:
			e.out("Account %s (%s): update", a.Name, a.Provider.Label())
			for _, st := range a.Steps {
				e.out("  %s", st.Text)
			}
			if a.Reason != "" {
				e.out("  note: %s", oneLine(a.Reason))
			}
		case a.Selected:
			e.out("Account %s (%s): cannot be updated - %s", a.Name, a.Provider.Label(), oneLine(a.Reason))
		case a.Selectable:
			e.out("Account %s (%s): holds the key, not selected", a.Name, a.Provider.Label())
		default:
			e.out("Account %s (%s): not selectable - %s", a.Name, a.Provider.Label(), oneLine(a.Reason))
		}
	}
	loc := p.Local
	e.out("")
	e.out("On this computer, when the rotation is finished:")
	e.out("  new key staged at %s", loc.StagedPath)
	e.out("  new key goes to %s", loc.LivePath)
	if loc.ArchiveDir != "" {
		e.out("  old key archived in %s", loc.ArchiveDir)
	}
	switch loc.ConfigStatus {
	case rotation.PreviewConfigEdits:
		for _, ed := range loc.ConfigEdits {
			e.out("  ssh_config %s line %d: %s %q", ed.File, ed.Line, ed.Kind, ed.Text)
		}
	case rotation.PreviewConfigManual:
		e.out("  ssh_config needs a manual change:\n%s", loc.ManualInstructions)
	case rotation.PreviewConfigError:
		e.out("  ssh_config cannot be planned: %s", loc.ConfigError)
	}
	for _, mh := range loc.ManualHosts {
		e.out("  rossh host %s follows the key", mh)
	}
	for _, w := range p.Warnings {
		e.say("Warning: %s", w)
	}
}

// loadJob loads a job by ID or by a unique prefix of its ID.
func (e *env) loadJob(id string) (*rotation.Job, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, errors.New("no job given")
	}
	if j, err := e.core.Store.Load(id); err == nil {
		return j, nil
	}
	jobs, err := e.core.Store.List()
	if err != nil {
		return nil, err
	}
	var match []*rotation.Job
	for _, j := range jobs {
		if strings.HasPrefix(j.ID, id) {
			match = append(match, j)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		return nil, fmt.Errorf("job %q not found; see rossh jobs", id)
	}
	return nil, fmt.Errorf("%q matches several jobs; give more of the ID", id)
}

func runFinish(e *env, args []string) error {
	cmd, _ := lookup("finish")
	fs := e.flags(cmd)
	force := fs.Bool("force", false, "finish even if some hosts or accounts are not done (they keep only the old key)")
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef(cmd, "give one job ID")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	job, err := e.loadJob(pos[0])
	if err != nil {
		return err
	}
	e.markJobKeys(job)
	q := fmt.Sprintf("Finish job %s: archive %s and put the new key in its place?", job.ID, job.OldKey.PrivatePath)
	if *force && !jobDone(job) {
		q = fmt.Sprintf("Not every host or account of job %s is done; those will only accept the old key, which is archived. Finish anyway?", job.ID)
	}
	if err := e.confirm(q); err != nil {
		return err
	}
	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	if err := e.core.Engine(inv).Finalize(e.ctx, job.ID, *force); err != nil {
		return err
	}
	job, err = e.core.Store.Load(job.ID)
	if err != nil {
		return err
	}
	e.printJobDoc(job)
	return nil
}

// printJobDoc prints a job without judging whether it is done.
func (e *env) printJobDoc(job *rotation.Job) {
	if e.opts.json {
		e.printJSON(map[string]any{"job": job})
		return
	}
	printJob(e.stdout, job)
}

func runRollback(e *env, args []string) error {
	cmd, _ := lookup("rollback")
	fs := e.flags(cmd)
	host := fs.String("host", "", "the host (alias or ID) to roll back; default every host and account that can be")
	account := fs.String("account", "", "the account (name or ID) of a rotation to roll back; default every host and account that can be")
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef(cmd, "give one job ID")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	job, err := e.loadJob(pos[0])
	if err != nil {
		return err
	}
	e.markJobKeys(job)

	var targets []rotation.HostJob
	var accTargets []rotation.AccountJob
	switch {
	case *host != "" || *account != "":
		if *host != "" {
			h, err := jobHost(job, *host)
			if err != nil {
				return err
			}
			targets = []rotation.HostJob{h}
		}
		if *account != "" {
			a, err := jobAccount(job, *account)
			if err != nil {
				return err
			}
			accTargets = []rotation.AccountJob{a}
		}
	default:
		for _, h := range job.Hosts {
			if rollbackable(job, h) {
				targets = append(targets, h)
			}
		}
		for _, a := range job.Accounts {
			if a.State != rotation.HostRolledBack && a.NeedsRevert() {
				accTargets = append(accTargets, a)
			}
		}
		if len(targets)+len(accTargets) == 0 {
			return fmt.Errorf("no host or account of job %s has anything to roll back", job.ID)
		}
	}
	var names []string
	for _, h := range targets {
		names = append(names, h.Alias)
	}
	for _, a := range accTargets {
		names = append(names, a.Name+" (account)")
	}
	what := "put the old key back"
	switch {
	case job.IsRemove():
		what = "put the removed key back"
	case job.IsGrant():
		what = "remove the lines this grant added"
	}
	if err := e.confirm(fmt.Sprintf("Roll back job %s on %d target(s) (%s): %s?", job.ID, len(names), strings.Join(names, ", "), what)); err != nil {
		return err
	}
	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	eng := e.core.Engine(inv)
	failed := 0
	for _, h := range targets {
		if err := eng.RollbackHost(e.ctx, job.ID, h.HostID); err != nil {
			failed++
			e.say("%s: %v", h.Alias, err)
			if e.ctx.Err() != nil {
				break
			}
		}
	}
	for _, a := range accTargets {
		if e.ctx.Err() != nil {
			break
		}
		if err := eng.RollbackAccount(e.ctx, job.ID, a.AccountID); err != nil {
			failed++
			e.say("%s: %v", a.Name, err)
		}
	}
	job, err = e.core.Store.Load(job.ID)
	if err != nil {
		return err
	}
	e.printJobDoc(job)
	if e.ctx.Err() != nil {
		return e.ctx.Err()
	}
	if failed > 0 {
		if len(names) == 1 {
			return fmt.Errorf("the rollback of %s failed", names[0])
		}
		return errPartial
	}
	return nil
}

// rollbackable reports whether host h of job has something to roll back.
func rollbackable(job *rotation.Job, h rotation.HostJob) bool {
	switch h.State {
	case rotation.HostRolledBack, rotation.HostUnsupported, rotation.HostSkipped:
		return false
	}
	switch {
	case job.IsRemove():
		return len(h.OldLines) > 0
	case job.IsGrant():
		return len(h.GrantLines) > 0 && (h.State == rotation.HostDone || h.State == rotation.HostPartial || h.State == rotation.HostGranting)
	}
	return h.NewLine != ""
}

// jobHost finds a host of a job by ID or alias.
func jobHost(job *rotation.Job, name string) (rotation.HostJob, error) {
	for _, h := range job.Hosts {
		if h.HostID == name {
			return h, nil
		}
	}
	var match []rotation.HostJob
	for _, h := range job.Hosts {
		if h.Alias == name {
			match = append(match, h)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		return rotation.HostJob{}, fmt.Errorf("host %q is not part of job %s", name, job.ID)
	}
	return rotation.HostJob{}, fmt.Errorf("%q names several hosts of job %s; use the host ID", name, job.ID)
}

// jobAccount finds an account target of a job by ID or name.
func jobAccount(job *rotation.Job, name string) (rotation.AccountJob, error) {
	if i := job.AccountIndex(name); i >= 0 {
		return job.Accounts[i], nil
	}
	var match []rotation.AccountJob
	for _, a := range job.Accounts {
		if strings.EqualFold(a.Name, name) {
			match = append(match, a)
		}
	}
	switch len(match) {
	case 1:
		return match[0], nil
	case 0:
		return rotation.AccountJob{}, fmt.Errorf("account %q is not part of job %s", name, job.ID)
	}
	return rotation.AccountJob{}, fmt.Errorf("%q names several accounts of job %s; use the account ID", name, job.ID)
}

func runRevert(e *env, args []string) error {
	cmd, _ := lookup("revert")
	fs := e.flags(cmd)
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef(cmd, "give one job ID")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	job, err := e.loadJob(pos[0])
	if err != nil {
		return err
	}
	e.markJobKeys(job)
	q := fmt.Sprintf("Revert job %s: undo it on every host", job.ID)
	if job.State == rotation.JobFinalized {
		q += " and put the old key back in " + job.OldKey.PrivatePath
	}
	if err := e.confirm(q + "?"); err != nil {
		return err
	}
	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	revertErr := e.core.Engine(inv).RevertJob(e.ctx, job.ID)
	if j, err := e.core.Store.Load(job.ID); err == nil {
		job = j
	}
	if revertErr != nil {
		if !e.opts.json {
			printJob(e.stderr, job)
		}
		return revertErr
	}
	e.printJobDoc(job)
	return nil
}

func runRemove(e *env, args []string) error {
	cmd, _ := lookup("remove")
	fs := e.flags(cmd)
	fp := fs.String("fingerprint", "", "SHA256 fingerprint of the key to remove (required)")
	hostList := fs.String("hosts", "", "comma-separated hosts (aliases or IDs) to remove it from (required)")
	reason := fs.String("reason", "", "why the key is removed; recorded in the job only")
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*fp) == "" || strings.TrimSpace(*hostList) == "" {
		return usagef(cmd, "--fingerprint and --hosts are required")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	all, err := inv.Hosts()
	if err != nil {
		return err
	}
	selected, err := resolveHosts(all, *hostList)
	if err != nil {
		return err
	}
	return e.startRemoval(inv, strings.TrimSpace(*fp), selected, *reason)
}

func runRevoke(e *env, args []string) error {
	cmd, _ := lookup("revoke")
	fs := e.flags(cmd)
	fp := fs.String("fingerprint", "", "SHA256 fingerprint of the key to revoke (required)")
	hostList := fs.String("hosts", "", "comma-separated hosts (aliases or IDs); default every host whose authorized_keys holds the key")
	reason := fs.String("reason", "", "why the key is revoked; recorded in the job only")
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	key := strings.TrimSpace(*fp)
	if key == "" {
		return usagef(cmd, "--fingerprint is required")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	all, err := inv.Hosts()
	if err != nil {
		return err
	}
	var selected []inventory.Host
	if strings.TrimSpace(*hostList) != "" {
		if selected, err = resolveHosts(all, *hostList); err != nil {
			return err
		}
	} else {
		m, _, err := e.probeHosts("")
		if err != nil {
			return err
		}
		selected = hostsHolding(all, m, key)
		if len(selected) == 0 {
			return fmt.Errorf("no host's authorized_keys holds %s", key)
		}
	}
	if *reason == "" {
		*reason = "Revoked from the command line"
	}
	return e.startRemoval(inv, key, selected, *reason)
}

// hostsHolding returns the hosts whose authorized_keys holds the key fp,
// one per server.
func hostsHolding(all []inventory.Host, m probe.Matrix, fp string) []inventory.Host {
	res := map[string]probe.HostResult{}
	for _, r := range m.Hosts {
		res[r.HostID] = r
	}
	var out []inventory.Host
	for _, h := range all {
		r, ok := res[h.ID]
		if !ok || h.DuplicateOf != "" {
			continue
		}
		if slices.ContainsFunc(r.Keys, func(k probe.KeyEntry) bool { return k.Fingerprint == fp }) {
			out = append(out, h)
		}
	}
	return out
}

func (e *env) startRemoval(inv *inventory.Inventory, fp string, selected []inventory.Host, reason string) error {
	q := fmt.Sprintf("Remove %s from %d host(s): %s? Hosts where this could lock you out are skipped.", fp, len(selected), aliases(selected))
	if err := e.confirm(q); err != nil {
		return err
	}
	job, err := e.core.Engine(inv).StartRemove(e.ctx, rotation.RemoveRequest{
		Fingerprint: fp,
		HostIDs:     hostIDs(selected),
		Reason:      reason,
	})
	if job == nil {
		if err == nil {
			err = errors.New("the removal ended without a job")
		}
		return err
	}
	if err != nil {
		printJob(e.stderr, job)
		return err
	}
	return e.jobResult(job)
}

func runJobs(e *env, args []string) error {
	cmd, _ := lookup("jobs")
	fs := e.flags(cmd)
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	if err := e.startCore(); err != nil {
		return err
	}
	jobs, err := e.core.Store.List()
	if err != nil {
		return err
	}
	if e.opts.json {
		e.printJSON(map[string]any{"jobs": nonNil(jobs)})
		return nil
	}
	if len(jobs) == 0 {
		e.out("No jobs yet.")
		return nil
	}
	tw := table(e.stdout, "ID\tCREATED\tKIND\tSTATE\tKEY\tHOSTS DONE")
	for _, j := range jobs {
		done := 0
		for _, h := range j.Hosts {
			if h.State == rotation.HostDone || (j.IsGrant() && h.State == rotation.HostAlreadyPresent) {
				done++
			}
		}
		subject := j.OldKey.PrivatePath
		switch {
		case j.IsRemove():
			subject = j.RemoveFingerprint
		case j.IsGrant():
			subject = grantSubject(j)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d/%d\n", j.ID, j.CreatedAt.Local().Format(time.DateTime), j.Kind, stateLabelJob(j.State), subject, done, len(j.Hosts))
	}
	return tw.Flush()
}

func runJob(e *env, args []string) error {
	cmd, _ := lookup("job")
	fs := e.flags(cmd)
	pos, err := parse(cmd, fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usagef(cmd, "give one job ID")
	}
	if err := e.startCore(); err != nil {
		return err
	}
	job, err := e.loadJob(pos[0])
	if err != nil {
		return err
	}
	e.printJobDoc(job)
	return nil
}
