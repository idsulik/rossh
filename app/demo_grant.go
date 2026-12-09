package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// Simulated grant jobs, following the engine's grant step (see
// rotation.StartGrant): plan against the file, skip servers without
// expiry-time support, back up, append, verify with a fresh login, and take
// the lines out again when that fails. The demo never contacts GitHub.

// demoGitHubLogin is the fictional GitHub user whose keys the demo imports.
const demoGitHubLogin = "casey-dev"

// Public halves of throwaway keys for the fictional GitHub user. Their
// private halves were discarded.
var demoGitHubKeys = []string{
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILIE2xPpAEMYdErpRo9pb+lzn6F4RmaC1FPkoT8ixk3O",
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICeLHe/hI2/5u9z6vSIf+TgHvYjV10h7uLCrf2SIVTRN",
}

// SSH version strings of the demo servers.
const (
	demoServerVersion    = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	demoOldServerVersion = "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2"
)

func (d *demoBackend) githubKeys(ctx context.Context, login string) ([]rotation.GrantKey, error) {
	if !gitprov.ValidGitHubLogin(login) {
		return nil, errors.New("not a valid GitHub login: use letters, digits and single hyphens, at most 39 characters, not starting with a hyphen")
	}
	if err := pause(ctx, 400, 900); err != nil {
		return nil, err
	}
	if !strings.EqualFold(login, demoGitHubLogin) {
		return nil, fmt.Errorf("%w (in demo mode, try %q)", gitprov.ErrNoSuchGitHubUser, demoGitHubLogin)
	}
	return rotation.ParseGrantKeys(strings.Join(demoGitHubKeys, "\n"), demoGitHubLogin+"@github")
}

func (d *demoBackend) previewGrant(req rotation.GrantRequest, m probe.Matrix) (rotation.GrantPreview, error) {
	rec, err := rotation.NewGrantRecord(req, time.Now())
	if err != nil {
		return rotation.GrantPreview{}, err
	}
	d.mu.Lock()
	selected, err := d.selectLocked(req.HostIDs)
	d.mu.Unlock()
	if err != nil {
		return rotation.GrantPreview{}, err
	}
	results := map[string]probe.HostResult{}
	for _, r := range m.Hosts {
		results[r.HostID] = r
	}
	p := rotation.GrantPreview{Keys: rec.Keys, Options: rec.Options, Expires: rec.Expires, From: rec.From, Warnings: []string{}}
	if rec.Expires != "" {
		p.Warnings = append(p.Warnings, fmt.Sprintf("The keys stop working at the start of %s in each server's time zone. Hosts that do not run OpenSSH 8.2 or later are skipped, so a temporary key is never added where it might not expire.", rec.Expires))
	}
	for _, h := range selected {
		r, ok := results[h.ID]
		var rp *probe.HostResult
		if ok {
			rp = &r
		}
		p.Hosts = append(p.Hosts, rotation.PreviewGrantHost(h.ID, h.Alias, rp, rec))
	}
	return p, nil
}

// selectLocked resolves host IDs as the engine does, refusing unknown hosts
// and two hosts on one server.
func (d *demoBackend) selectLocked(ids []string) ([]inventory.Host, error) {
	if len(ids) == 0 {
		return nil, errors.New("no hosts selected")
	}
	byID := map[string]inventory.Host{}
	for _, h := range d.inventoryLocked() {
		byID[h.ID] = h
	}
	var out []inventory.Host
	seen := map[string]string{}
	for _, id := range ids {
		h, ok := byID[id]
		if !ok {
			return nil, fmt.Errorf("unknown host %q", id)
		}
		if other, dup := seen[h.Endpoint]; dup {
			return nil, fmt.Errorf("%w: %s and %s (%s)", rotation.ErrDuplicateEndpoint, other, h.Alias, h.Endpoint)
		}
		seen[h.Endpoint] = h.Alias
		out = append(out, h)
	}
	return out, nil
}

func (d *demoBackend) startGrant(ctx context.Context, req rotation.GrantRequest) (string, error) {
	now := time.Now()
	rec, err := rotation.NewGrantRecord(req, now)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	selected, err := d.selectLocked(req.HostIDs)
	if err != nil {
		d.mu.Unlock()
		return "", err
	}
	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		d.mu.Unlock()
		return "", err
	}
	job := &rotation.Job{
		ID:        appdata.Timestamp(now) + "-" + hex.EncodeToString(rb[:]),
		CreatedAt: now.UTC(),
		Kind:      rotation.JobKindGrant,
		State:     rotation.JobRunning,
		Grant:     rec,
	}
	for _, h := range selected {
		job.Hosts = append(job.Hosts, rotation.HostJob{
			HostID: h.ID, Alias: h.Alias, Endpoint: h.Endpoint,
			State: rotation.HostPending, UpdatedAt: now.UTC(),
		})
	}
	d.jobs[job.ID] = job
	d.active[job.ID] = true
	d.emitJobLocked(job)
	d.mu.Unlock()

	idx := make([]int, len(job.Hosts))
	for i := range idx {
		idx[i] = i
	}
	go func() {
		defer d.untrack(job.ID)
		d.runHosts(ctx, job.ID, idx)
	}()
	return job.ID, nil
}

// lineOptions returns the options text of an authorized_keys line.
func lineOptions(line string) string {
	if ls := authkeys.Parse([]byte(line)).Lines; len(ls) == 1 {
		return ls[0].Options
	}
	return ""
}

// lineFingerprint returns the key fingerprint of an authorized_keys line.
func lineFingerprint(line string) string {
	if ls := authkeys.Parse([]byte(line)).Lines; len(ls) == 1 {
		return ls[0].Fingerprint
	}
	return ""
}

// grantStep simulates the engine's grant of keys on one host.
func (d *demoBackend) grantStep(ctx context.Context, jobID string, i int) {
	if ctx.Err() != nil {
		return
	}
	d.mu.Lock()
	j := d.jobs[jobID]
	h := j.Hosts[i]
	rec := j.Grant.Clone()
	dh := d.hostByID(h.HostID)
	d.mu.Unlock()

	s := &demoStep{d: d, jobID: jobID, i: i}
	if h.Error != "" {
		s.keep(nil)
	}
	stop := func(err error) {
		switch {
		case ctx.Err() != nil:
			s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", ctx.Err()))
		case s.state() == rotation.HostGranting:
			s.keep(err)
		default:
			s.set(rotation.HostFailed, err)
		}
	}
	if dh == nil {
		stop(fmt.Errorf("host %q is no longer in the inventory", h.HostID))
		return
	}
	authed, err := d.dial(ctx, dh)
	if err != nil {
		stop(err)
		return
	}
	if err := pause(ctx, 250, 600); err != nil {
		stop(err)
		return
	}

	d.mu.Lock()
	version := dh.serverVersion
	var add, present, different []string
	for _, k := range rec.Keys {
		line, ok := dh.authorized[k.Fingerprint]
		switch {
		case !ok:
			add = append(add, k.Line)
		case lineOptions(line) == rec.Options:
			present = append(present, k.Fingerprint)
		default:
			different = append(different, k.Fingerprint)
		}
	}
	d.mu.Unlock()
	s.update(func(h *rotation.HostJob) { h.ServerVersion = version })

	finish := func(state rotation.HostState, err error) {
		s.update(func(h *rotation.HostJob) {
			h.State, h.Error, h.GrantPresent, h.GrantLines = state, errText(err), present, nil
		})
	}
	switch {
	case len(different) > 0:
		finish(rotation.HostPresentDifferent, fmt.Errorf("already in ~/.ssh/authorized_keys with other options (%s); rossh never changes an existing line, so nothing was changed. Remove that line first (or roll back the grant that added it) to grant with these options", strings.Join(different, ", ")))
		return
	case len(add) == 0:
		finish(rotation.HostAlreadyPresent, nil)
		return
	case rec.Expires != "" && !rotation.SupportsExpiryTime(version):
		finish(rotation.HostSkipped, fmt.Errorf("server does not support expiry-time; not granted (the server reports %q; OpenSSH 8.2 or later is needed)", version))
		return
	}

	if h.BackupPath == "" {
		if err := pause(ctx, 300, 700); err != nil {
			stop(err)
			return
		}
		s.update(func(h *rotation.HostJob) {
			h.BackupPath = ".ssh/authorized_keys.rossh-" + appdata.Timestamp(time.Now())
			h.State = rotation.HostBackedUp
		})
	}
	s.update(func(h *rotation.HostJob) {
		h.GrantLines, h.GrantPresent = add, present
		h.State, h.Error = rotation.HostGranting, ""
	})
	if err := pause(ctx, 400, 900); err != nil {
		s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", err))
		return
	}
	d.mu.Lock()
	for _, l := range add {
		dh.authorized[lineFingerprint(l)] = l
	}
	d.mu.Unlock()

	// Verify with a fresh login with the user's own key. It runs even if
	// the job is being cancelled.
	_ = pause(context.Background(), 700, 1400)
	d.mu.Lock()
	fail := dh.failGrantVerifyOnce
	dh.failGrantVerifyOnce = false
	if fail {
		for _, l := range add {
			delete(dh.authorized, lineFingerprint(l))
		}
	}
	d.mu.Unlock()
	if fail {
		hc := dh.host.Config
		s.set(rotation.HostFailed, fmt.Errorf("signing in again with the key rossh logged in with (%s) failed: ssh %s@%s:%d: read: connection reset by peer; the added lines were removed again",
			authed, hc.User, hc.HostName, hc.Port))
		return
	}
	s.set(rotation.HostDone, nil)
}

// grantRollbackable mirrors the engine's rule: only hosts rossh added
// lines to can be rolled back, never those that already had the keys.
func grantRollbackable(h rotation.HostJob) error {
	switch {
	case h.State == rotation.HostRolledBack:
		return fmt.Errorf("%s is already rolled back", h.Alias)
	case h.State == rotation.HostAlreadyPresent || h.State == rotation.HostPresentDifferent:
		return fmt.Errorf("the key was already on %s before this grant, so rossh leaves it there", h.Alias)
	case len(h.GrantLines) == 0 || (h.State != rotation.HostDone && h.State != rotation.HostPartial && h.State != rotation.HostGranting):
		return fmt.Errorf("nothing was added to %s, so there is nothing to roll back", h.Alias)
	}
	return nil
}

// rollbackGrant removes the lines a grant added to one host. The caller
// holds the job (acquireLocked) but not d.mu.
func (d *demoBackend) rollbackGrant(ctx context.Context, j *rotation.Job, i int, hostID string) error {
	d.mu.Lock()
	var dh *demoHost
	err := func() error {
		switch {
		case j.State != rotation.JobRunning && j.State != rotation.JobCompleted:
			return fmt.Errorf("job %s is %s; its hosts cannot be rolled back", j.ID, j.State)
		case i < 0:
			return fmt.Errorf("host %q is not part of job %s", hostID, j.ID)
		}
		if err := grantRollbackable(j.Hosts[i]); err != nil {
			return err
		}
		if dh = d.hostByID(hostID); dh == nil {
			return fmt.Errorf("host %q is no longer in the inventory", hostID)
		}
		return nil
	}()
	d.mu.Unlock()
	if err != nil {
		return err
	}
	if _, err := d.dial(ctx, dh); err != nil {
		return fmt.Errorf("roll back %s: %w", j.Hosts[i].Alias, err)
	}
	if err := pause(ctx, 500, 1000); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.removeGrantLinesLocked(j, i, dh); err != nil {
		j.Hosts[i].Error = err.Error()
		d.emitJobLocked(j)
		return err
	}
	d.emitJobLocked(j)
	return nil
}

// removeGrantLinesLocked removes host i's added lines, matched by key and
// options, and marks the host rolled back; a line changed since refuses.
func (d *demoBackend) removeGrantLinesLocked(j *rotation.Job, i int, dh *demoHost) error {
	h := &j.Hosts[i]
	for _, l := range h.GrantLines {
		if cur, ok := dh.authorized[lineFingerprint(l)]; ok && lineOptions(cur) != lineOptions(l) {
			return fmt.Errorf("roll back %s: the line of %s was changed since rossh added it (its options are now %q); nothing was changed", h.Alias, lineFingerprint(l), lineOptions(cur))
		}
	}
	for _, l := range h.GrantLines {
		delete(dh.authorized, lineFingerprint(l))
	}
	h.State, h.Error = rotation.HostRolledBack, ""
	h.UpdatedAt = time.Now().UTC()
	return nil
}

// revertGrant rolls back every host a grant added lines to.
func (d *demoBackend) revertGrant(ctx context.Context, j *rotation.Job) error {
	d.mu.Lock()
	if j.State != rotation.JobRunning && j.State != rotation.JobCompleted {
		d.mu.Unlock()
		return fmt.Errorf("job %s is %s and cannot be reverted", j.ID, j.State)
	}
	var idx []int
	for i, h := range j.Hosts {
		if grantRollbackable(h) == nil {
			idx = append(idx, i)
		}
	}
	d.mu.Unlock()
	for _, i := range idx {
		d.mu.Lock()
		dh := d.hostByID(j.Hosts[i].HostID)
		d.mu.Unlock()
		if dh == nil {
			continue
		}
		if _, err := d.dial(ctx, dh); err != nil {
			return fmt.Errorf("the job was not reverted, because some hosts could not be rolled back: %w", err)
		}
		if err := pause(ctx, 400, 900); err != nil {
			return err
		}
		d.mu.Lock()
		err := d.removeGrantLinesLocked(j, i, dh)
		d.emitJobLocked(j)
		d.mu.Unlock()
		if err != nil {
			return fmt.Errorf("the job was not reverted, because some hosts could not be rolled back: %w", err)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	j.State = rotation.JobReverted
	d.emitJobLocked(j)
	return nil
}
