package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/health"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/settings"
	"github.com/idsulik/rossh/internal/sshconfig"
	"github.com/idsulik/rossh/internal/terminal"
)

// realBackend works on the user's real ~/.ssh and real hosts, through the
// core shared with the command line (see package core). It adds what only
// the app needs: events to the frontend, and the in-process tracking of the
// jobs this process runs.
type realBackend struct {
	*core.Core
	emit emitFunc

	mu     sync.Mutex
	active activeSet
	// starts maps the start key (see startKey) of a job that is starting
	// to its pending start, until its job ID is known.
	starts map[string]*pendingStart
}

// startKey identifies what a starting job works on, so its first event can
// be matched to the call that started it before its ID is known: the
// rotated key's path for a rotation, the fingerprint for a removal, the
// granted keys' fingerprints for a grant. Only one job per start key can be
// starting at a time.
func startKey(kind rotation.JobKind, subject string) string {
	switch kind {
	case rotation.JobKindRemove:
		return "remove:" + subject
	case rotation.JobKindGrant:
		return "grant:" + subject
	}
	return "rotate:" + subject
}

// jobStartKey is startKey for an existing job.
func jobStartKey(j *rotation.Job) string {
	switch {
	case j.IsRemove():
		return startKey(rotation.JobKindRemove, j.RemoveFingerprint)
	case j.IsGrant():
		return startKey(rotation.JobKindGrant, grantJobSubject(j))
	}
	return startKey(rotation.JobKindRotate, j.OldKey.PrivatePath)
}

// pendingStart learns the job ID of a rotation from its first event.
type pendingStart struct {
	id    string
	ready chan struct{}
}

func newRealBackend(emit emitFunc, broker *Broker) (*realBackend, error) {
	c, err := core.New(broker.Passphrase, broker.HostKey)
	if err != nil {
		return nil, err
	}
	r := &realBackend{
		Core:   c,
		emit:   emit,
		active: activeSet{},
		starts: map[string]*pendingStart{},
	}
	c.OnEvent = r.onEvent
	return r, nil
}

func (r *realBackend) inventory() (*inventory.Inventory, error) { return r.Inventory() }

func (r *realBackend) engine(inv *inventory.Inventory) *rotation.Engine { return r.Engine(inv) }

// onEvent forwards engine events to the frontend. Several engines may run
// at once, so it serializes them.
func (r *realBackend) onEvent(ev rotation.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ev.Job != nil && !r.active[ev.JobID] {
		if ps, ok := r.starts[jobStartKey(ev.Job)]; ok && ps.id == "" {
			ps.id = ev.JobID
			r.active[ev.JobID] = true
			close(ps.ready)
		}
	}
	r.emit(EventJobUpdate, ev.Job)
}

func (r *realBackend) listKeys() ([]keys.LocalKey, error) {
	return r.ListKeys()
}

func (r *realBackend) listHosts() ([]inventory.Host, error) {
	return r.ListHosts()
}

func (r *realBackend) listManualHosts() ([]inventory.ManualHost, error) {
	return r.Manual.List()
}

func (r *realBackend) saveManualHost(h inventory.ManualHost) (inventory.ManualHost, error) {
	return r.Manual.Save(h)
}

func (r *realBackend) deleteManualHost(id string) error {
	return r.Manual.Delete(id)
}

func (r *realBackend) probe() (probeRun, error) {
	run, err := r.Probe(probe.DefaultWorkers, nil)
	if err != nil {
		return nil, err
	}
	return probeRun(run), nil
}

func (r *realBackend) startRotation(ctx context.Context, req rotation.StartRequest) (string, error) {
	if req.KeyPath == "" {
		return "", errors.New("no key selected")
	}
	abs, err := filepath.Abs(req.KeyPath)
	if err != nil {
		return "", fmt.Errorf("resolve key path: %w", err)
	}
	return r.startJob(startKey(rotation.JobKindRotate, abs), "rotation of "+abs, func(e *rotation.Engine) error {
		_, err := e.Start(ctx, req)
		return err
	})
}

func (r *realBackend) startRemoval(ctx context.Context, req rotation.RemoveRequest) (string, error) {
	fp := strings.TrimSpace(req.Fingerprint)
	if fp == "" {
		return "", errors.New("no key selected")
	}
	req.Fingerprint = fp
	return r.startJob(startKey(rotation.JobKindRemove, fp), "removal of "+fp, func(e *rotation.Engine) error {
		_, err := e.StartRemove(ctx, req)
		return err
	})
}

// startJob runs start on a fresh engine in the background and returns the
// new job's ID as soon as its first event arrives (the job is saved before
// any host is touched), or start's error if it ends without creating a job.
// key is the job's start key; what names the job in messages.
func (r *realBackend) startJob(key, what string, start func(e *rotation.Engine) error) (string, error) {
	inv, err := r.inventory()
	if err != nil {
		return "", err
	}

	ps := &pendingStart{ready: make(chan struct{})}
	r.mu.Lock()
	if _, busy := r.starts[key]; busy {
		r.mu.Unlock()
		return "", fmt.Errorf("a %s is already starting", what)
	}
	r.starts[key] = ps
	r.mu.Unlock()

	errc := make(chan error, 1)
	go func() {
		err := start(r.engine(inv))
		r.mu.Lock()
		if r.starts[key] == ps {
			delete(r.starts, key)
		}
		id := ps.id
		delete(r.active, id)
		r.mu.Unlock()
		if err != nil && id != "" {
			// The job record holds the outcome; this is for diagnostics.
			log.Printf("job %s: %v", id, err)
		}
		errc <- err
	}()

	select {
	case <-ps.ready:
		return ps.id, nil
	case err := <-errc:
		r.mu.Lock()
		id := ps.id
		r.mu.Unlock()
		if id != "" {
			return id, nil
		}
		if err == nil {
			err = fmt.Errorf("the %s ended without creating a job", what)
		}
		return "", err
	}
}

func (r *realBackend) run(jobID string, f func() error) error {
	r.mu.Lock()
	if r.active[jobID] {
		r.mu.Unlock()
		return rotation.ErrJobBusy
	}
	r.active[jobID] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.active, jobID)
		r.mu.Unlock()
	}()
	return f()
}

func (r *realBackend) resumeJob(ctx context.Context, jobID string) error {
	inv, err := r.inventory()
	if err != nil {
		return err
	}
	return r.run(jobID, func() error { return r.engine(inv).Resume(ctx, jobID) })
}

func (r *realBackend) retryHosts(ctx context.Context, jobID string, hostIDs []string) error {
	inv, err := r.inventory()
	if err != nil {
		return err
	}
	return r.run(jobID, func() error { return r.engine(inv).Retry(ctx, jobID, hostIDs) })
}

func (r *realBackend) retryTargets(ctx context.Context, jobID string, hostIDs, accountIDs []string) error {
	inv, err := r.inventory()
	if err != nil {
		return err
	}
	return r.run(jobID, func() error { return r.engine(inv).RetryTargets(ctx, jobID, hostIDs, accountIDs) })
}

func (r *realBackend) rollbackAccount(ctx context.Context, jobID, accountID string) error {
	return r.withEngine(jobID, func(e *rotation.Engine) error { return e.RollbackAccount(ctx, jobID, accountID) })
}

func (r *realBackend) rotationAccounts(ctx context.Context, keyPath string) ([]rotation.AccountPlan, error) {
	return r.RotationAccounts(ctx, keyPath)
}

// withEngine runs f on an engine built from ssh_config as it is now, while
// no other operation runs on the job.
func (r *realBackend) withEngine(jobID string, f func(e *rotation.Engine) error) error {
	inv, err := r.inventory()
	if err != nil {
		return err
	}
	return r.run(jobID, func() error { return f(r.engine(inv)) })
}

func (r *realBackend) finalizeJob(ctx context.Context, jobID string, force bool) error {
	return r.withEngine(jobID, func(e *rotation.Engine) error { return e.Finalize(ctx, jobID, force) })
}

func (r *realBackend) rollbackHost(ctx context.Context, jobID, hostID string) error {
	return r.withEngine(jobID, func(e *rotation.Engine) error { return e.RollbackHost(ctx, jobID, hostID) })
}

func (r *realBackend) revertJob(ctx context.Context, jobID string) error {
	return r.withEngine(jobID, func(e *rotation.Engine) error { return e.RevertJob(ctx, jobID) })
}

func (r *realBackend) cleanupBackups(ctx context.Context, jobID string) error {
	return r.withEngine(jobID, func(e *rotation.Engine) error { return e.CleanupBackups(ctx, jobID) })
}

func (r *realBackend) deleteArchivedKey(jobID string) error {
	return r.withEngine(jobID, func(e *rotation.Engine) error { return e.DeleteArchivedKey(jobID) })
}

func (r *realBackend) listJobs() ([]*rotation.Job, error) {
	return r.Store.List()
}

func (r *realBackend) resumableJobs() ([]*rotation.Job, error) {
	jobs, err := r.Store.List()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	res := r.active.resumable(jobs)
	r.mu.Unlock()
	// A job that another rossh process (the CLI) is running is not
	// interrupted.
	out := res[:0]
	for _, j := range res {
		if !r.JobBusyElsewhere(j.ID) {
			out = append(out, j)
		}
	}
	return out, nil
}

func (r *realBackend) listHostNotes() (map[string]string, error) {
	return r.Notes.List()
}

func (r *realBackend) setHostNote(hostID, note string) error {
	return r.Notes.Set(hostID, note)
}

func (r *realBackend) configLocations() (map[string]ConfigLocation, error) {
	cfg, err := sshconfig.Load(r.ConfigPath())
	if err != nil {
		return nil, err
	}
	out := map[string]ConfigLocation{}
	for _, alias := range cfg.Hosts() {
		out[configIDPrefix+alias] = hostLocation(cfg, alias)
	}
	return out, nil
}

func (r *realBackend) openHostInEditor(hostID string) error {
	alias, ok := strings.CutPrefix(hostID, configIDPrefix)
	if !ok || alias == "" {
		return errors.New("only hosts from ~/.ssh/config can be opened in an editor")
	}
	cfg, err := sshconfig.Load(r.ConfigPath())
	if err != nil {
		return err
	}
	loc := hostLocation(cfg, alias)
	if loc.File == "" {
		loc.File = r.ConfigPath()
	}
	return openInEditor(loc.File)
}

func (r *realBackend) reloadConfig() error {
	_, err := sshconfig.Load(r.ConfigPath())
	return err
}

func (r *realBackend) getSettings() (settings.Settings, error) {
	return r.Settings.Load()
}

func (r *realBackend) saveSettings(s settings.Settings) (settings.Settings, error) {
	return r.Settings.Save(s)
}

func (r *realBackend) keyHealth(now time.Time, threshold time.Duration) ([]health.Finding, error) {
	return r.KeyHealth(now, threshold)
}

func (r *realBackend) fixPermissions() ([]string, error) {
	return r.FixPermissions()
}

func (r *realBackend) previewRotation(ctx context.Context, req rotation.StartRequest, m probe.Matrix) (rotation.Preview, error) {
	return r.Preview(ctx, req, m)
}

func (r *realBackend) openTerminal(hostID string) (TerminalResult, error) {
	l, err := r.OpenTerminal(hostID)
	if err != nil {
		return TerminalResult{}, err
	}
	return TerminalResult{Launched: true, Command: l.Display, Terminal: terminal.Label(l.Terminal)}, nil
}
