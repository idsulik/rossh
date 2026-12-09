// Package app is the thin facade that exposes the rossh core to the frontend
// as a Wails service.
//
// Long operations run in the background and report progress through events
// (see events.go). Questions for the user, such as key passphrases and
// unknown host keys, arrive as EventPrompt and are answered with
// AnswerPrompt.
//
// With ROSSH_DEMO=1 the App runs against canned, in-memory data (see
// demo.go): it never reads ~/.ssh, never writes to the data directory and
// never opens a network connection.
package app

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/health"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/settings"
)

// DemoEnv is the environment variable that enables demo mode. "1" starts
// with a clean history; "interrupted" also adds an interrupted rotation, so
// that resuming can be tried.
const DemoEnv = "ROSSH_DEMO"

var (
	// ErrProbeRunning is returned by StartProbe while a probe is running.
	ErrProbeRunning = errors.New("a probe is already running")
	errNotStarted   = errors.New("rossh is still starting")
)

// backend does the work behind the bound methods: the real one on the
// user's machine, or the in-memory demo.
type backend interface {
	listKeys() ([]keys.LocalKey, error)
	listHosts() ([]inventory.Host, error)
	listManualHosts() ([]inventory.ManualHost, error)
	saveManualHost(h inventory.ManualHost) (inventory.ManualHost, error)
	deleteManualHost(id string) error
	// probe prepares a probe run; errors that prevent probing at all are
	// returned here, before the run starts.
	probe() (probeRun, error)
	// probeOne prepares a probe of one host and its other aliases.
	probeOne(hostID string) (probeRun, error)
	startRotation(ctx context.Context, req rotation.StartRequest) (string, error)
	// startRemoval starts a remove job and returns its ID once it is
	// saved.
	startRemoval(ctx context.Context, req rotation.RemoveRequest) (string, error)
	// startGrant starts a grant job and returns its ID once it is saved.
	startGrant(ctx context.Context, req rotation.GrantRequest) (string, error)
	// previewGrant predicts a grant from the probe matrix m, without
	// changing anything or connecting anywhere.
	previewGrant(req rotation.GrantRequest, m probe.Matrix) (rotation.GrantPreview, error)
	// githubKeys fetches a GitHub user's public keys (the demo: a
	// fictional user, without any network access).
	githubKeys(ctx context.Context, login string) ([]rotation.GrantKey, error)
	resumeJob(ctx context.Context, jobID string) error
	retryHosts(ctx context.Context, jobID string, hostIDs []string) error
	// retryTargets runs the given hosts, then the given account targets,
	// of a rotation again.
	retryTargets(ctx context.Context, jobID string, hostIDs, accountIDs []string) error
	// rollbackAccount rolls one account target of a rotation back.
	rollbackAccount(ctx context.Context, jobID, accountID string) error
	// rotationAccounts describes every account as a target of a rotation
	// of the key at keyPath, from fresh listings of their keys.
	rotationAccounts(ctx context.Context, keyPath string) ([]rotation.AccountPlan, error)
	finalizeJob(ctx context.Context, jobID string, force bool) error
	rollbackHost(ctx context.Context, jobID, hostID string) error
	revertJob(ctx context.Context, jobID string) error
	cleanupBackups(ctx context.Context, jobID string) error
	deleteArchivedKey(jobID string) error
	listJobs() ([]*rotation.Job, error)
	resumableJobs() ([]*rotation.Job, error)
	listHostNotes() (map[string]string, error)
	setHostNote(hostID, note string) error
	configLocations() (map[string]ConfigLocation, error)
	// openHostInEditor opens the file defining a config host in a text
	// editor. The demo only pretends to.
	openHostInEditor(hostID string) error
	// reloadConfig reads ssh_config again and reports whether it can be
	// read.
	reloadConfig() error
	getSettings() (settings.Settings, error)
	saveSettings(s settings.Settings) (settings.Settings, error)
	// keyHealth checks the local keys; keys older than threshold count as
	// old.
	keyHealth(now time.Time, threshold time.Duration) ([]health.Finding, error)
	// fixPermissions tightens the modes keyHealth reports and returns the
	// paths it changed.
	fixPermissions() ([]string, error)
	// previewRotation predicts what a rotation would change from the
	// probe matrix m, without changing anything or connecting anywhere.
	previewRotation(ctx context.Context, req rotation.StartRequest, m probe.Matrix) (rotation.Preview, error)
	// openTerminal opens an ssh session to a host in the user's terminal.
	// The demo only describes what it would run.
	openTerminal(hostID string) (TerminalResult, error)

	// Git hosting accounts. The demo keeps fictional accounts in memory
	// and never contacts a provider or the secret store.
	listAccounts() ([]AccountView, error)
	saveAccount(in AccountInput) (AccountView, error)
	deleteAccount(id string) error
	checkAccount(ctx context.Context, id string) (AccountCheck, error)
	accountKeys(ctx context.Context) ([]AccountKeyList, error)
	// replaceOnAccount replaces a finalised rotation's old key with the
	// new one on an account (add, verify over SSH, delete) and records
	// the outcome in the job.
	replaceOnAccount(ctx context.Context, jobID, accountID string) (gitprov.Replacement, error)
	// removeAccountKey removes one key from a Git hosting account behind
	// the guards of gitprov.RemoveKey and records the attempt;
	// keyRemovals lists those records, newest first. The demo removes
	// fictional keys and keeps its records in memory.
	removeAccountKey(ctx context.Context, accountID, keyID, fingerprint string) (gitprov.Removal, error)
	keyRemovals() ([]accounts.KeyRemoval, error)

	// Cloud accounts. discoverCloud lists every cloud account's running
	// VMs and keeps them as inventory hosts; cloudDiscoveries reports the
	// last discovery without contacting anything; replaceOnCloudAccount
	// replaces a finalised rotation's old key in a cloud account's key
	// list (import, then delete) and records the outcome in the job. The
	// demo uses fictional accounts and VMs.
	discoverCloud(ctx context.Context) ([]CloudStatus, error)
	cloudDiscoveries() ([]CloudStatus, error)
	replaceOnCloudAccount(ctx context.Context, jobID, accountID string) (cloud.Replacement, error)
}

// probeRun probes every host, calling onResult per host, and returns the
// matrix.
type probeRun func(ctx context.Context, onResult func(probe.HostResult)) probe.Matrix

// App is the Wails-bound service. Its exported methods become frontend
// bindings.
type App struct {
	demoMode string
	emit     emitFunc
	// openURL opens a URL in the system browser (nil: through Wails).
	openURL func(string) error

	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	broker   *Broker
	b        backend
	startErr error

	probing atomic.Bool
	// probed holds the latest probe results for Audit; guarded by mu.
	probed probeState
}

// New returns an App ready to be registered as a Wails service. Demo mode
// is chosen here from ROSSH_DEMO.
func New() *App {
	mode := strings.TrimSpace(os.Getenv(DemoEnv))
	if mode == "0" || strings.EqualFold(mode, "false") {
		mode = ""
	}
	return &App{demoMode: mode, emit: wailsEmit}
}

// ServiceStartup builds the backend. It is called by Wails before the
// window opens. Jobs left running by an earlier session are not resumed:
// the frontend lists them with ResumableJobs and offers to resume them.
func (a *App) ServiceStartup(_ context.Context, _ application.ServiceOptions) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ctx, a.cancel = context.WithCancel(context.Background())
	a.broker = NewBroker(
		func(p Prompt) { a.emit(EventPrompt, p) },
		func(id string) { a.emit(EventPromptDone, id) },
	)
	if a.demoMode != "" {
		a.b = newDemoBackend(a.emit, a.broker, a.demoMode == "interrupted")
		return nil
	}
	b, err := newRealBackend(a.emit, a.broker)
	if err != nil {
		// Report the problem from every call instead of refusing to open.
		a.startErr = err
		return nil
	}
	a.b = b
	return nil
}

// ServiceShutdown cancels every running operation and pending prompt.
func (a *App) ServiceShutdown() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
	return nil
}

func (a *App) backend() (backend, context.Context, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.startErr != nil {
		return nil, nil, a.startErr
	}
	if a.b == nil {
		return nil, nil, errNotStarted
	}
	return a.b, a.ctx, nil
}

// IsDemo reports whether rossh runs in demo mode.
func (a *App) IsDemo() bool {
	return a.demoMode != ""
}

// ListKeys returns the local private keys in ~/.ssh.
func (a *App) ListKeys() ([]keys.LocalKey, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	ks, err := b.listKeys()
	return nonNil(ks), err
}

// ListHosts returns the inventory: ssh_config hosts, then manual hosts,
// then the VMs of the last cloud discovery.
func (a *App) ListHosts() ([]inventory.Host, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	hs, err := b.listHosts()
	return nonNil(hs), err
}

// ListManualHosts returns the hosts added in rossh, as entered, for
// editing. Their inventory IDs are "manual:<ID>".
func (a *App) ListManualHosts() ([]inventory.ManualHost, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	hs, err := b.listManualHosts()
	return nonNil(hs), err
}

// SaveManualHost adds a manual host (empty ID) or replaces the one with the
// same ID, and returns it as stored.
func (a *App) SaveManualHost(h inventory.ManualHost) (inventory.ManualHost, error) {
	b, _, err := a.backend()
	if err != nil {
		return inventory.ManualHost{}, err
	}
	h.ID = strings.TrimPrefix(h.ID, manualIDPrefix)
	return b.saveManualHost(h)
}

// DeleteManualHost removes a manual host. id may be the manual host ID or
// its inventory ID ("manual:<ID>").
func (a *App) DeleteManualHost(id string) error {
	b, _, err := a.backend()
	if err != nil {
		return err
	}
	id = strings.TrimPrefix(id, manualIDPrefix)
	if err := b.deleteManualHost(id); err != nil {
		return err
	}
	// The note belongs to the host; a failure to drop it is harmless.
	_ = b.setHostNote(manualIDPrefix+id, "")
	return nil
}

// ListHostNotes returns the note of every host that has one, by host ID.
func (a *App) ListHostNotes() (map[string]string, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	notes, err := b.listHostNotes()
	if notes == nil {
		notes = map[string]string{}
	}
	return notes, err
}

// SetHostNote stores a short note (at most inventory.MaxNoteLength
// characters) for a host, or removes it when note is empty. Notes live in
// rossh's data directory and are never written to ssh_config.
func (a *App) SetHostNote(hostID, note string) error {
	b, _, err := a.backend()
	if err != nil {
		return err
	}
	return b.setHostNote(hostID, note)
}

// ConfigLocations returns, by host ID, where each ssh_config host is
// defined.
func (a *App) ConfigLocations() (map[string]ConfigLocation, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	locs, err := b.configLocations()
	if locs == nil {
		locs = map[string]ConfigLocation{}
	}
	return locs, err
}

// OpenHostInEditor opens the file that holds a config host's Host block in
// the OS default text editor. In demo mode it does nothing.
func (a *App) OpenHostInEditor(hostID string) error {
	b, _, err := a.backend()
	if err != nil {
		return err
	}
	return b.openHostInEditor(hostID)
}

// ReloadConfig reads ssh_config again and starts a new probe. In demo mode
// it does nothing.
func (a *App) ReloadConfig() error {
	b, _, err := a.backend()
	if err != nil {
		return err
	}
	if err := b.reloadConfig(); err != nil {
		return err
	}
	if a.IsDemo() {
		return nil
	}
	return a.StartProbe()
}

const (
	manualIDPrefix = "manual:"
	configIDPrefix = "config:"
)

// StartProbe probes every host in the background. Each result arrives as
// EventProbeHost and the whole matrix as EventProbeDone. Only one probe
// runs at a time.
func (a *App) StartProbe() error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	if !a.probing.CompareAndSwap(false, true) {
		return ErrProbeRunning
	}
	run, err := b.probe()
	if err != nil {
		a.probing.Store(false)
		return err
	}
	a.resetProbe()
	go func() {
		defer a.probing.Store(false)
		m := run(ctx, func(r probe.HostResult) {
			r.TrustedLocal = nonNil(r.TrustedLocal)
			r.Keys = nonNil(r.Keys)
			a.recordProbe(r)
			a.emit(EventProbeHost, r)
		})
		m.Keys = nonNil(m.Keys)
		m.Hosts = nonNil(m.Hosts)
		for i := range m.Hosts {
			m.Hosts[i].TrustedLocal = nonNil(m.Hosts[i].TrustedLocal)
			m.Hosts[i].Keys = nonNil(m.Hosts[i].Keys)
		}
		a.probeDone(m)
		a.emit(EventProbeDone, m)
	}()
	return nil
}

// IsProbing reports whether a probe is running.
func (a *App) IsProbing() bool {
	return a.probing.Load()
}

// StartRotation starts rotating a key and returns the new job's ID as soon
// as the job is saved. The rotation goes on in the background; every change
// arrives as EventJobUpdate. A passphrase prompt for the key may be shown
// before the job is created.
func (a *App) StartRotation(req rotation.StartRequest) (string, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return "", err
	}
	return b.startRotation(ctx, req)
}

// ResumeJob continues the interrupted hosts of a job. It returns when the
// run ends; progress arrives as EventJobUpdate.
func (a *App) ResumeJob(id string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.resumeJob(ctx, id)
}

// RetryHosts runs the rotation again for the given hosts of a job. It
// returns when the run ends; progress arrives as EventJobUpdate.
func (a *App) RetryHosts(jobID string, hostIDs []string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.retryHosts(ctx, jobID, hostIDs)
}

// RetryTargets runs the rotation again for the given hosts and account
// targets of a job (hosts first, then accounts), such as failed, partial
// or interrupted ones; done targets are skipped. It returns when the run
// ends; progress arrives as EventJobUpdate.
func (a *App) RetryTargets(jobID string, hostIDs, accountIDs []string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.retryTargets(ctx, jobID, hostIDs, accountIDs)
}

// RetryAccounts is RetryTargets for account targets only.
func (a *App) RetryAccounts(jobID string, accountIDs []string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	if len(accountIDs) == 0 {
		return errors.New("no accounts selected")
	}
	return b.retryTargets(ctx, jobID, nil, accountIDs)
}

// RollbackAccount rolls one account target of a rotation back: the old key
// is added again if missing and the job's new key removed (after the
// rotation was finished, a new key verified there is kept, so the account
// holds both: AccountJob.KeptNewKey). Progress arrives as EventJobUpdate.
func (a *App) RollbackAccount(jobID, accountID string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.rollbackAccount(ctx, jobID, accountID)
}

// RotationAccounts lists every configured account as a possible target of
// a rotation of the key at keyPath, from fresh listings of the accounts'
// keys (nothing is changed). Accounts whose listing holds the key are
// selectable (Selectable) and are the default selection; an account whose
// listing failed has Status "unknown" and the reason in Reason, and is
// never reported as not holding the key.
func (a *App) RotationAccounts(keyPath string) ([]rotation.AccountPlan, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return []rotation.AccountPlan{}, err
	}
	plans, err := b.rotationAccounts(ctx, keyPath)
	return nonNilPlans(plans), err
}

// nonNilPlans gives the frontend [] rather than null in account plans.
func nonNilPlans(plans []rotation.AccountPlan) []rotation.AccountPlan {
	plans = nonNil(plans)
	for i := range plans {
		plans[i].OldKeys = nonNil(plans[i].OldKeys)
		plans[i].UncheckedRegions = nonNil(plans[i].UncheckedRegions)
		plans[i].Steps = nonNil(plans[i].Steps)
	}
	return plans
}

// FinalizeJob replaces the local key with the new one. Unless force is
// set, every host and account target must be done (or unsupported because
// it never held the old key); with force, the others are recorded in
// FinalizeRecord.ForcedHosts and ForcedAccounts.
func (a *App) FinalizeJob(jobID string, force bool) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.finalizeJob(ctx, jobID, force)
}

// RollbackHost puts the old key back on one host of a job.
func (a *App) RollbackHost(jobID, hostID string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.rollbackHost(ctx, jobID, hostID)
}

// RevertJob undoes a whole job: every host and, if it was finalised, the
// local key.
func (a *App) RevertJob(jobID string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.revertJob(ctx, jobID)
}

// CleanupBackups removes the remote authorized_keys backups of a job.
func (a *App) CleanupBackups(jobID string) error {
	b, ctx, err := a.backend()
	if err != nil {
		return err
	}
	return b.cleanupBackups(ctx, jobID)
}

// DeleteArchivedKey deletes the archived old private key of a finalised
// job.
func (a *App) DeleteArchivedKey(jobID string) error {
	b, _, err := a.backend()
	if err != nil {
		return err
	}
	return b.deleteArchivedKey(jobID)
}

// ListJobs returns every job, newest first.
func (a *App) ListJobs() ([]*rotation.Job, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	js, err := b.listJobs()
	return nonNil(js), err
}

// ResumableJobs returns the jobs that were interrupted (left running by an
// earlier session or a cancelled run) and are not running now. They are
// never resumed automatically.
func (a *App) ResumableJobs() ([]*rotation.Job, error) {
	b, _, err := a.backend()
	if err != nil {
		return nil, err
	}
	js, err := b.resumableJobs()
	return nonNil(js), err
}

// AnswerPrompt answers a prompt received as EventPrompt. secret is the
// passphrase for passphrase prompts and is ignored otherwise; accept=false
// declines the prompt.
func (a *App) AnswerPrompt(id string, accept bool, secret string) error {
	a.mu.Lock()
	br := a.broker
	a.mu.Unlock()
	if br == nil {
		return ErrUnknownPrompt
	}
	return br.Answer(id, accept, secret)
}

// activeSet holds the IDs of jobs being run by this process.
type activeSet map[string]bool

// resumable returns the running jobs of jobs that are not in s.
func (s activeSet) resumable(jobs []*rotation.Job) []*rotation.Job {
	var out []*rotation.Job
	for _, j := range jobs {
		if j.State == rotation.JobRunning && !s[j.ID] {
			out = append(out, j)
		}
	}
	return out
}

// nonNil turns a nil slice into an empty one, so the frontend receives []
// rather than null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
