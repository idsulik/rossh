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
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/rotation"
)

// Simulated remove jobs, following the engine's removal step (see
// rotation.StartRemove): lockout guards, backup, removal, verification with
// a fresh login, and putting the lines back when verification fails.

// unfinishedForRemovalLocked refuses to remove a key that an unfinished job
// still works with, as the engine does.
func (d *demoBackend) unfinishedForRemovalLocked(fp string) error {
	for _, j := range d.jobs {
		switch {
		case j.IsRemove() && j.RemoveFingerprint == fp && removeUnfinished(j):
			return fmt.Errorf("job %s is already removing %s; resume, retry or revert it first", j.ID, fp)
		case j.IsRotate() && (j.State == rotation.JobRunning || j.State == rotation.JobAwaitingFinalize) &&
			(j.OldKey.Fingerprint == fp || j.NewFingerprint == fp):
			return fmt.Errorf("job %s is rotating the key %s; finish or revert it first", j.ID, fp)
		}
	}
	return nil
}

// removeUnfinished reports whether a remove job is running or has a host in
// progress.
func removeUnfinished(j *rotation.Job) bool {
	if j.State == rotation.JobRunning {
		return true
	}
	if j.State != rotation.JobCompleted {
		return false
	}
	for _, h := range j.Hosts {
		if inProgress(h.State) {
			return true
		}
	}
	return false
}

func (d *demoBackend) startRemoval(ctx context.Context, req rotation.RemoveRequest) (string, error) {
	fp := strings.TrimSpace(req.Fingerprint)
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) == len("SHA256:") {
		return "", fmt.Errorf("invalid key fingerprint %q: a SHA256 fingerprint is expected", req.Fingerprint)
	}
	if len(req.HostIDs) == 0 {
		return "", errors.New("no hosts selected")
	}

	d.mu.Lock()
	inv := d.inventoryLocked()
	byID := map[string]inventory.Host{}
	for _, h := range inv {
		byID[h.ID] = h
	}
	var selected []inventory.Host
	seen := map[string]string{}
	for _, id := range req.HostIDs {
		h, ok := byID[id]
		if !ok {
			d.mu.Unlock()
			return "", fmt.Errorf("unknown host %q", id)
		}
		if other, dup := seen[h.Endpoint]; dup {
			d.mu.Unlock()
			return "", fmt.Errorf("%w: %s and %s (%s)", rotation.ErrDuplicateEndpoint, other, h.Alias, h.Endpoint)
		}
		seen[h.Endpoint] = h.Alias
		selected = append(selected, h)
	}
	if err := d.unfinishedForRemovalLocked(fp); err != nil {
		d.mu.Unlock()
		return "", err
	}

	now := time.Now()
	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		d.mu.Unlock()
		return "", err
	}
	job := &rotation.Job{
		ID:                appdata.Timestamp(now) + "-" + hex.EncodeToString(rb[:]),
		CreatedAt:         now.UTC(),
		Kind:              rotation.JobKindRemove,
		State:             rotation.JobRunning,
		RemoveFingerprint: fp,
	}
	job.Reason, job.ReasonNote = rotation.NormalizeReason(req.Reason, req.ReasonNote)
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

// removeGuardsLocked returns why removing fp from dh could lock the user out,
// or nil; authed is the key the editing session logged in with.
func removeGuardsLocked(dh *demoHost, fp, authed string) error {
	if authed == fp {
		return errors.New("this is the key rossh logged in with to this host, so removing it could lock you out; make sure another key you hold works here first")
	}
	if len(dh.authorized)-1+dh.unknownKeys == 0 {
		return errors.New("it is the only key in ~/.ssh/authorized_keys; removing it would leave no key in the file")
	}
	if _, ok := dh.authorized[authed]; !ok {
		return fmt.Errorf("the key rossh logged in with (%s) is not in ~/.ssh/authorized_keys (it may come from another AuthorizedKeysFile or command), so rossh cannot prove that a key you hold still works after the removal", authed)
	}
	return nil
}

// removeStep simulates the engine's removal of a key from one host.
func (d *demoBackend) removeStep(ctx context.Context, jobID string, i int) {
	if ctx.Err() != nil {
		return
	}
	d.mu.Lock()
	j := d.jobs[jobID]
	h := j.Hosts[i]
	fp := j.RemoveFingerprint
	dh := d.hostByID(h.HostID)
	d.mu.Unlock()

	s := &demoStep{d: d, jobID: jobID, i: i}
	if h.Error != "" {
		s.keep(nil)
	}
	// stop ends the step after a failure that changed nothing in this run.
	stop := func(err error) {
		switch {
		case ctx.Err() != nil:
			s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", ctx.Err()))
		case s.state() == rotation.HostRemoving:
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
	line, present := dh.authorized[fp]
	guard := removeGuardsLocked(dh, fp, authed)
	index := dh.lineIndex
	d.mu.Unlock()
	if !present {
		if s.state() == rotation.HostRemoving {
			// An earlier run removed it; prove access again.
			_ = pause(context.Background(), 600, 1200)
			s.set(rotation.HostDone, nil)
		} else {
			s.set(rotation.HostSkipped, errors.New("the key is not in ~/.ssh/authorized_keys; there is nothing to remove"))
		}
		return
	}
	if guard != nil {
		if s.state() == rotation.HostRemoving {
			s.keep(guard)
		} else {
			s.set(rotation.HostSkipped, guard)
		}
		return
	}

	if h.BackupPath == "" {
		if err := pause(ctx, 300, 700); err != nil {
			stop(err)
			return
		}
		s.update(func(h *rotation.HostJob) {
			h.BackupPath = ".ssh/authorized_keys.rossh-" + appdata.Timestamp(time.Now())
			if h.State != rotation.HostRemoving {
				h.State = rotation.HostBackedUp
			}
		})
	}

	// Record what is removed before writing, then remove it.
	s.update(func(h *rotation.HostJob) {
		h.OldLines = []string{line}
		h.OldLineIndex = index
		h.OldLineIndexes = []int{index}
		h.VerifiedWith = authed
		h.State = rotation.HostRemoving
	})
	if err := pause(ctx, 400, 900); err != nil {
		s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", err))
		return
	}
	d.mu.Lock()
	delete(dh.authorized, fp)
	d.mu.Unlock()

	// Verify with a fresh connection offering only the key the editing
	// session logged in with. It runs even if the job is being cancelled.
	_ = pause(context.Background(), 700, 1400)
	d.mu.Lock()
	failVerify := dh.failRemoveVerifyOnce
	dh.failRemoveVerifyOnce = false
	if failVerify {
		dh.authorized[fp] = line
	}
	d.mu.Unlock()
	if failVerify {
		hc := dh.host.Config
		s.set(rotation.HostFailed, fmt.Errorf("verification with the key rossh logged in with (%s) failed: ssh %s@%s:%d: read: connection reset by peer; the removed lines were put back",
			authed, hc.User, hc.HostName, hc.Port))
		return
	}
	s.set(rotation.HostDone, nil)
}

// rollbackRemove puts the removed lines back on one host of a remove job.
// The caller holds the job (acquireLocked) but not d.mu.
func (d *demoBackend) rollbackRemove(ctx context.Context, j *rotation.Job, i int, hostID string) error {
	d.mu.Lock()
	var dh *demoHost
	err := func() error {
		switch {
		case j.State != rotation.JobRunning && j.State != rotation.JobCompleted:
			return fmt.Errorf("job %s is %s; its hosts cannot be rolled back", j.ID, j.State)
		case i < 0:
			return fmt.Errorf("host %q is not part of job %s", hostID, j.ID)
		case j.Hosts[i].State == rotation.HostRolledBack:
			return fmt.Errorf("%s is already rolled back", j.Hosts[i].Alias)
		case len(j.Hosts[i].OldLines) == 0:
			return fmt.Errorf("nothing was removed from %s, so there is nothing to roll back", j.Hosts[i].Alias)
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
	d.reinsertLocked(j, i, dh)
	d.emitJobLocked(j)
	return nil
}

// reinsertLocked puts host i's removed lines back unless the key is there,
// and marks the host rolled back.
func (d *demoBackend) reinsertLocked(j *rotation.Job, i int, dh *demoHost) {
	h := &j.Hosts[i]
	if dh != nil && len(h.OldLines) > 0 {
		if _, ok := dh.authorized[j.RemoveFingerprint]; !ok {
			dh.authorized[j.RemoveFingerprint] = h.OldLines[0]
		}
	}
	h.State = rotation.HostRolledBack
	h.Error = ""
	h.UpdatedAt = time.Now().UTC()
}

// revertRemove rolls back every host of a remove job that had lines removed.
func (d *demoBackend) revertRemove(ctx context.Context, j *rotation.Job) error {
	d.mu.Lock()
	if j.State != rotation.JobRunning && j.State != rotation.JobCompleted {
		d.mu.Unlock()
		return fmt.Errorf("job %s is %s and cannot be reverted", j.ID, j.State)
	}
	var idx []int
	for i, h := range j.Hosts {
		if len(h.OldLines) > 0 && h.State != rotation.HostRolledBack {
			idx = append(idx, i)
		}
	}
	d.mu.Unlock()

	for _, i := range idx {
		d.mu.Lock()
		dh := d.hostByID(j.Hosts[i].HostID)
		d.mu.Unlock()
		if dh != nil {
			if _, err := d.dial(ctx, dh); err != nil {
				return fmt.Errorf("the job was not reverted, because some hosts could not be rolled back; retry when they are reachable: %w", err)
			}
		}
		if err := pause(ctx, 400, 900); err != nil {
			return err
		}
		d.mu.Lock()
		d.reinsertLocked(j, i, dh)
		d.emitJobLocked(j)
		d.mu.Unlock()
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	j.State = rotation.JobReverted
	d.emitJobLocked(j)
	return nil
}
