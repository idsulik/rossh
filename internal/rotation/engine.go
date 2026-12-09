package rotation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
)

const (
	// DefaultWorkers is the number of hosts rotated in parallel when
	// Engine.Workers is not positive.
	DefaultWorkers = 8
	// DefaultHostTimeout is used when Engine.HostTimeout is zero.
	DefaultHostTimeout = 20 * time.Second
	// StagedSuffix is appended to the old private key path to name the
	// staged new key.
	StagedSuffix = ".rossh-new"
)

var (
	// ErrDuplicateEndpoint is returned by Start when two selected hosts
	// reach the same login endpoint; editing one file from two workers
	// could undo each other's changes.
	ErrDuplicateEndpoint = errors.New("two selected hosts point to the same server")
	// ErrJobBusy is returned when a job is already being run by this
	// engine.
	ErrJobBusy = errors.New("the job is already running")
)

// Event reports a persisted change to a job. Job is a snapshot the receiver
// may keep.
type Event struct {
	JobID string `json:"jobId"`
	Job   *Job   `json:"job"`
}

// StartRequest asks for a new rotation.
type StartRequest struct {
	// KeyPath is the private key to rotate.
	KeyPath string `json:"keyPath"`
	// HostIDs are inventory host IDs.
	HostIDs []string `json:"hostIds"`
	// AccountIDs are the Git hosting and cloud accounts whose key lists
	// the run updates, after the hosts (see AccountJob). Each must have
	// its credentials and hold the old key in a fresh listing, or Start
	// refuses the request. A rotation needs at least one host or account.
	AccountIDs []string `json:"accountIds"`
	// NewType is the type of the new key; empty means Ed25519.
	NewType keys.KeyType `json:"newType"`
	// Bits is the RSA or ECDSA size; 0 means the default.
	Bits int `json:"bits"`
	// Passphrase encrypts the new private key when not empty. It is never
	// stored.
	Passphrase string `json:"passphrase"`
	// Reason is why the key is being rotated, such as "Scheduled rotation".
	// It is recorded in the job only and never written to a server.
	Reason string `json:"reason"`
	// ReasonNote is an optional free-text addition to Reason, at most
	// MaxReasonNoteLength characters. Like Reason, it stays local.
	ReasonNote string `json:"reasonNote"`
}

// MaxReasonNoteLength is the longest ReasonNote kept, in characters; Start
// cuts longer notes.
const MaxReasonNoteLength = 200

// NormalizeReason trims a rotation reason and its note, and cuts the note
// to MaxReasonNoteLength characters.
func NormalizeReason(reason, note string) (string, string) {
	reason, note = strings.TrimSpace(reason), strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > MaxReasonNoteLength {
		note = strings.TrimSpace(string([]rune(note)[:MaxReasonNoteLength]))
	}
	return reason, note
}

// Engine runs rotation jobs.
type Engine struct {
	Store     *Store
	Connector Connector
	// Keyring holds the staged signer during a job and loads it again,
	// asking for its passphrase, when a job is resumed.
	Keyring *keys.Keyring
	// Hosts lists the inventory.
	Hosts func() ([]inventory.Host, error)
	// Workers bounds how many hosts are rotated at once (DefaultWorkers if
	// not positive).
	Workers int
	// Now returns the current time (time.Now if nil).
	Now func() time.Time
	// OnEvent, if set, is called after every persisted change, never
	// concurrently.
	OnEvent func(Event)
	// HostTimeout bounds each remote operation on a host (reading,
	// backing up and writing authorized_keys, and the verification
	// round trip). Logins are bounded by the dialer. When an operation
	// times out the engine gives up on the host and closes its
	// connection. DefaultHostTimeout if zero.
	HostTimeout time.Duration

	// SSHDir is the user's SSH directory (~/.ssh). Finalisation archives
	// old keys in <SSHDir>/rossh-archive/<timestamp>/. Finalize, RevertJob
	// and DeleteArchivedKey need it.
	SSHDir string
	// SSHConfigPath is the ssh_config file that finalisation edits after
	// a key type change. Empty means no config edits.
	SSHConfigPath string
	// Manual, if set, is the manual host store whose identity files follow
	// the key when it moves.
	Manual *inventory.ManualStore
	// Agent, if set, connects to ssh-agent. Finalisation swaps the old key
	// for the new one there if the old key is loaded, and RevertJob swaps
	// it back. An agent that cannot be reached (sshclient.ErrNoAgent) is
	// skipped.
	Agent func() (agent.Agent, io.Closer, error)
	// Locks, if set, are the cross-process file locks shared with other
	// rossh processes (the app and the CLI). Every operation on a job
	// holds the job's lock, and every step that edits a server's
	// authorized_keys holds its endpoint's lock, on top of the in-process
	// locks. A lock another process holds beyond the bounded wait fails
	// the operation (or host step) with an appdata.ErrLockBusy error.
	Locks *appdata.Locks

	// Accounts gives access to the accounts a rotation updates (see
	// StartRequest.AccountIDs). Without it, a rotation cannot have
	// account targets.
	Accounts AccountBackend
	// AccountVerifyDelays are the waits between the attempts to verify a
	// new key on a Git account (nil: gitprov.DefaultVerifyDelays; an
	// empty non-nil slice: one attempt).
	AccountVerifyDelays []time.Duration

	// hook, if set (by tests), runs after each local step of Finalize,
	// RevertJob and DeleteArchivedKey. An error stops the operation right
	// there, as a crash would.
	hook func(step string) error

	mu        sync.Mutex
	busy      map[string]bool
	fileLocks map[string]func()
}

// step marks the end of a local step for tests.
func (e *Engine) step(name string) error {
	if e.hook == nil {
		return nil
	}
	return e.hook(name)
}

// checkLocal is check plus what the local operations need.
func (e *Engine) checkLocal() error {
	if err := e.check(); err != nil {
		return err
	}
	if e.SSHDir == "" {
		return errors.New("rotation: Engine needs SSHDir for local key changes")
	}
	return nil
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Engine) hostTimeout() time.Duration {
	if e.HostTimeout > 0 {
		return e.HostTimeout
	}
	return DefaultHostTimeout
}

func (e *Engine) check() error {
	if e.Store == nil || e.Connector == nil || e.Keyring == nil || e.Hosts == nil {
		return errors.New("rotation: Engine needs a Store, Connector, Keyring and Hosts")
	}
	return nil
}

// acquire marks jobID as running and takes its cross-process lock. It
// returns ErrJobBusy if this engine already runs the job, or the lock's
// error if another rossh process holds it.
func (e *Engine) acquire(jobID string) error {
	e.mu.Lock()
	if e.busy == nil {
		e.busy = map[string]bool{}
	}
	if e.busy[jobID] {
		e.mu.Unlock()
		return ErrJobBusy
	}
	e.busy[jobID] = true
	e.mu.Unlock()
	if e.Locks == nil {
		return nil
	}
	unlock, err := e.Locks.Job(context.Background(), jobID)
	e.mu.Lock()
	defer e.mu.Unlock()
	if err != nil {
		delete(e.busy, jobID)
		return err
	}
	if e.fileLocks == nil {
		e.fileLocks = map[string]func(){}
	}
	e.fileLocks[jobID] = unlock
	return nil
}

func (e *Engine) release(jobID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.busy, jobID)
	if unlock := e.fileLocks[jobID]; unlock != nil {
		delete(e.fileLocks, jobID)
		unlock()
	}
}

// lockJobFile takes only the cross-process lock of jobID, for the short
// load-modify-save of a record outside a run. Nothing is held without
// Locks.
func (e *Engine) lockJobFile(jobID string) (unlock func(), err error) {
	if e.Locks == nil {
		return func() {}, nil
	}
	return e.Locks.Job(context.Background(), jobID)
}

// hostLocks serialises the steps that edit one server's authorized_keys,
// whatever job they belong to. It is shared by every Engine in the process,
// since the app builds a new Engine for each operation.
var hostLocks = &endpointLocks{m: map[string]chan struct{}{}}

// endpointLocks holds one lock per login endpoint. Each lock is a channel
// with room for one token, so waiting for it can be cancelled.
type endpointLocks struct {
	mu sync.Mutex
	m  map[string]chan struct{}
}

func (l *endpointLocks) get(key string) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	ch := l.m[key]
	if ch == nil {
		ch = make(chan struct{}, 1)
		l.m[key] = ch
	}
	return ch
}

// lockHost waits until no other step (of any job, in any Engine of this
// process) works on h's endpoint, and takes the lock; with Locks, it then
// takes the endpoint's cross-process lock too, so another rossh process
// does not edit the same server meanwhile. authorized_keys is
// replaced as a whole, without compare-and-swap, so two steps on one server
// at once could undo each other's edits. The caller must call the returned
// unlock, normally with defer so that it runs on every path; calling it
// more than once is harmless. If ctx ends first, its error is returned and
// nothing is held.
func (e *Engine) lockHost(ctx context.Context, h HostJob) (unlock func(), err error) {
	key := h.Endpoint
	if key == "" {
		key = "host:" + h.HostID
	}
	ch := hostLocks.get(key)
	select {
	case ch <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	fileUnlock := func() {}
	if e.Locks != nil {
		fu, err := e.Locks.Endpoint(ctx, key)
		if err != nil {
			<-ch
			return nil, err
		}
		fileUnlock = fu
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			fileUnlock()
			<-ch
		})
	}, nil
}

// Start generates the new key, stages it next to the old one, persists the
// job and only then rotates the selected hosts, then updates the selected
// accounts. It returns the job as it stands when every target has run, in
// JobAwaitingFinalize. Target failures are recorded in the job, not
// returned. If ctx is cancelled, targets that were not finished keep their
// state for Resume (accounts not started are not touched), the job stays
// JobRunning and ctx's error is returned with it.
//
// The selected accounts are checked before the key is generated: each must
// have its credentials and its fresh listing must hold the old key. An
// account that fails the check, including one whose listing fails, refuses
// the whole request with the account named, so it can be deselected.
//
// Hosts run before accounts: a server is where a lockout can happen, so it
// gets the run's full attention first, and a run cancelled during the
// hosts leaves every account untouched.
func (e *Engine) Start(ctx context.Context, req StartRequest) (*Job, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	if req.KeyPath == "" {
		return nil, errors.New("no key selected")
	}
	if len(req.HostIDs) == 0 && len(dedup(req.AccountIDs)) == 0 {
		return nil, errors.New("no hosts or accounts selected")
	}
	newType := req.NewType
	if newType == "" {
		newType = keys.KeyEd25519
	}
	switch newType {
	case keys.KeyEd25519, keys.KeyRSA, keys.KeyECDSA:
	default:
		return nil, fmt.Errorf("unsupported key type %q", newType)
	}

	selected, err := e.selectHosts(req.HostIDs)
	if err != nil {
		return nil, err
	}
	oldPath, err := filepath.Abs(req.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("resolve key path: %w", err)
	}
	oldRef, oldComment, err := e.describeOldKey(ctx, oldPath)
	if err != nil {
		return nil, err
	}
	staged := oldPath + StagedSuffix
	if err := e.checkNoUnfinishedJob(oldPath, staged); err != nil {
		return nil, err
	}

	now := e.now()
	accountJobs, err := e.prepareAccounts(ctx, req.AccountIDs, oldRef.Fingerprint, now)
	if err != nil {
		return nil, err
	}
	pass := []byte(req.Passphrase)
	defer clear(pass)
	priv, authLine, pub, err := keys.Generate(newType, req.Bits, authkeys.NextComment(oldComment, now), pass)
	if err != nil {
		return nil, err
	}
	defer clear(priv)
	signer, err := signerFromPEM(priv, pass)
	if err != nil {
		return nil, err
	}
	if err := writeStaged(staged, priv, authLine); err != nil {
		return nil, err
	}

	id, err := newJobID(now)
	if err != nil {
		removeStaged(staged)
		return nil, err
	}
	job := &Job{
		ID:                id,
		CreatedAt:         now.UTC(),
		Kind:              JobKindRotate,
		State:             JobRunning,
		OldKey:            oldRef,
		NewType:           newType,
		NewBits:           req.Bits,
		StagedPath:        staged,
		NewFingerprint:    ssh.FingerprintSHA256(pub),
		NewAuthorizedLine: strings.TrimSpace(string(authLine)),
	}
	job.Reason, job.ReasonNote = NormalizeReason(req.Reason, req.ReasonNote)
	for _, h := range selected {
		job.Hosts = append(job.Hosts, HostJob{
			HostID:    h.ID,
			Alias:     h.Alias,
			Endpoint:  h.Endpoint,
			State:     HostPending,
			UpdatedAt: now.UTC(),
		})
	}
	job.Accounts = accountJobs

	if err := e.acquire(job.ID); err != nil {
		removeStaged(staged)
		return nil, err
	}
	defer e.release(job.ID)

	// The job reaches the disk before any host or account is touched.
	r := &run{e: e, job: job}
	r.mu.Lock()
	err = r.saveLocked()
	r.mu.Unlock()
	if err != nil {
		removeStaged(staged)
		return nil, err
	}
	e.Keyring.Put(staged, signer)

	return e.execute(ctx, r, signer, upTo(len(job.Hosts)), upTo(len(job.Accounts)))
}

// upTo returns 0, 1, ..., n-1.
func upTo(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

// Resume continues every host and account that was interrupted part-way
// (pending, backed up, new key added or verified; for a remove job,
// removing), for example after a crash. For a rotation the staged key is
// loaded from StagedPath through the Keyring, which asks for its passphrase
// if needed. Each target's steps are idempotent, so running them again is
// safe whatever happened before the interruption.
func (e *Engine) Resume(ctx context.Context, jobID string) error {
	_, err := e.rerun(ctx, jobID, func(j *Job) (targets, error) {
		var t targets
		for i, h := range j.Hosts {
			if h.State.inProgress() {
				t.hosts = append(t.hosts, i)
			}
		}
		for i, a := range j.Accounts {
			if a.State.inProgress() {
				t.accounts = append(t.accounts, i)
			}
		}
		return t, nil
	})
	return err
}

// Retry runs the per-host steps again for the given hosts of a job, such as
// failed, partial or interrupted ones. Hosts that are already done are
// skipped; rolled-back hosts and hosts outside the job are refused.
func (e *Engine) Retry(ctx context.Context, jobID string, hostIDs []string) error {
	if len(hostIDs) == 0 {
		return errors.New("no hosts selected")
	}
	return e.RetryTargets(ctx, jobID, hostIDs, nil)
}

// RetryTargets is Retry for hosts and account targets at once: the hosts
// run first, then the accounts. Targets that are done are skipped;
// rolled-back targets and targets outside the job are refused.
func (e *Engine) RetryTargets(ctx context.Context, jobID string, hostIDs, accountIDs []string) error {
	if len(hostIDs) == 0 && len(accountIDs) == 0 {
		return errors.New("no hosts or accounts selected")
	}
	_, err := e.rerun(ctx, jobID, func(j *Job) (targets, error) {
		var t targets
		seen := map[int]bool{}
		for _, id := range hostIDs {
			i := j.hostIndex(id)
			switch {
			case i < 0:
				return t, fmt.Errorf("host %q is not part of job %s", id, j.ID)
			case j.Hosts[i].State == HostRolledBack:
				return t, fmt.Errorf("host %q was rolled back and cannot be retried", id)
			case j.Hosts[i].State == HostDone || seen[i]:
				continue
			}
			seen[i] = true
			t.hosts = append(t.hosts, i)
		}
		seen = map[int]bool{}
		for _, id := range accountIDs {
			i := j.AccountIndex(id)
			switch {
			case i < 0:
				return t, fmt.Errorf("account %q is not part of job %s", id, j.ID)
			case j.Accounts[i].State == HostRolledBack:
				return t, fmt.Errorf("account %s was rolled back and cannot be retried", j.Accounts[i].Name)
			case j.Accounts[i].State == HostDone || seen[i]:
				continue
			}
			seen[i] = true
			t.accounts = append(t.accounts, i)
		}
		return t, nil
	})
	return err
}

// targets are the indexes of the hosts and account targets of a run.
type targets struct{ hosts, accounts []int }

func (t targets) empty() bool { return len(t.hosts) == 0 && len(t.accounts) == 0 }

func (e *Engine) rerun(ctx context.Context, jobID string, sel func(*Job) (targets, error)) (*Job, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	if err := e.acquire(jobID); err != nil {
		return nil, err
	}
	defer e.release(jobID)

	job, err := e.Store.Load(jobID)
	if err != nil {
		return nil, err
	}
	if err := job.checkKind(); err != nil {
		return nil, err
	}
	switch {
	case !job.IsRotate():
		if job.State != JobRunning && job.State != JobCompleted {
			return nil, fmt.Errorf("job %s is %s and can no longer be resumed or retried", job.ID, job.State)
		}
	case job.State != JobRunning && job.State != JobAwaitingFinalize:
		return nil, fmt.Errorf("job %s is %s and can no longer be resumed or retried", job.ID, job.State)
	}
	if job.Finalize != nil {
		return nil, fmt.Errorf("finalisation of job %s has started; finish it or revert the job", job.ID)
	}
	t, err := sel(job)
	if err != nil {
		return nil, err
	}
	r := &run{e: e, job: job}
	var signer ssh.Signer
	if !t.empty() {
		if job.IsRotate() {
			if signer, err = e.stagedSigner(ctx, job); err != nil {
				return nil, err
			}
		}
		r.mu.Lock()
		job.State = JobRunning
		err = r.saveLocked()
		r.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return e.execute(ctx, r, signer, t.hosts, t.accounts)
}

// execute runs the hosts at idx, then the account targets at accIdx, and
// then marks the job as awaiting finalisation (a remove or grant job:
// completed), unless ctx was cancelled.
func (e *Engine) execute(ctx context.Context, r *run, signer ssh.Signer, idx, accIdx []int) (*Job, error) {
	if len(idx) > 0 {
		e.runHosts(ctx, r, signer, idx)
	}
	if len(accIdx) > 0 && ctx.Err() == nil && r.job.IsRotate() {
		e.runAccounts(ctx, r, signer, accIdx)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() == nil {
		r.job.State = JobAwaitingFinalize
		if !r.job.IsRotate() {
			r.job.State = JobCompleted
		}
	}
	err := r.saveLocked()
	snap := r.job.Clone()
	if cerr := ctx.Err(); cerr != nil {
		return snap, cerr
	}
	return snap, err
}

// runHosts runs the host steps for idx with a bounded worker pool. Hosts not
// yet started when ctx is cancelled are left as they are. A remove job's
// hosts run removeStep, and a grant job's grantStep, with the plain
// connector: it offers only the keys the user holds (agent and identity
// files), never a job key.
func (e *Engine) runHosts(ctx context.Context, r *run, signer ssh.Signer, idx []int) {
	conn := e.Connector
	step := func(i int) { e.hostStep(ctx, r, conn, signer, i) }
	switch {
	case r.job.IsRemove():
		step = func(i int) { e.removeStep(ctx, r, conn, i) }
	case r.job.IsGrant():
		step = func(i int) { e.grantStep(ctx, r, conn, i) }
	}
	if x, ok := conn.(extraSignerConnector); ok && r.job.IsRotate() {
		conn = x.withExtra([]ssh.Signer{signer})
	}
	workers := e.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	workers = min(workers, len(idx))

	next := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range next {
				step(i)
			}
		})
	}
feed:
	for _, i := range idx {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
}

// stagedSigner returns the staged key of job, loading it if needed, and
// checks that it is the key the job recorded.
func (e *Engine) stagedSigner(ctx context.Context, job *Job) (ssh.Signer, error) {
	if !job.IsRotate() {
		return nil, fmt.Errorf("%w: job %s has no staged key", ErrNotApplicable, job.ID)
	}
	s, err := e.Keyring.Signer(ctx, job.StagedPath)
	if err != nil {
		return nil, fmt.Errorf("load the staged key: %w", err)
	}
	if fp := ssh.FingerprintSHA256(s.PublicKey()); fp != job.NewFingerprint {
		return nil, fmt.Errorf("the staged key %s (%s) is not the key of job %s (%s)", job.StagedPath, fp, job.ID, job.NewFingerprint)
	}
	return s, nil
}

// selectHosts resolves ids against the inventory and rejects duplicate
// endpoints.
func (e *Engine) selectHosts(ids []string) ([]inventory.Host, error) {
	all, err := e.Hosts()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]inventory.Host, len(all))
	for _, h := range all {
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
			return nil, fmt.Errorf("%w: %s and %s (%s)", ErrDuplicateEndpoint, other, h.Alias, h.Endpoint)
		}
		seen[h.Endpoint] = h.Alias
		out = append(out, h)
	}
	return out, nil
}

// describeOldKey identifies the key at path by the fingerprint of its
// private half, and returns the comment of its public key file.
func (e *Engine) describeOldKey(ctx context.Context, path string) (KeyRef, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return KeyRef{}, "", fmt.Errorf("read the key to rotate: %w", err)
	}
	var pub ssh.PublicKey
	_, perr := ssh.ParseRawPrivateKey(data)
	clear(data)
	var missing *ssh.PassphraseMissingError
	if errors.As(perr, &missing) && missing.PublicKey != nil {
		// OpenSSH-format keys carry their public half in the clear.
		pub = missing.PublicKey
	} else {
		s, err := e.Keyring.Signer(ctx, path)
		if err != nil {
			return KeyRef{}, "", err
		}
		pub = s.PublicKey()
	}
	t, err := keyTypeOf(pub)
	if err != nil {
		return KeyRef{}, "", err
	}
	ref := KeyRef{PrivatePath: path, Fingerprint: ssh.FingerprintSHA256(pub), Type: t}

	var comment string
	pubPath := path + ".pub"
	if b, err := os.ReadFile(pubPath); err == nil {
		for _, l := range authkeys.Parse(b).Lines {
			if !l.IsKey {
				continue
			}
			if l.Fingerprint != ref.Fingerprint {
				return KeyRef{}, "", fmt.Errorf("%s does not match the private key %s; fix or remove it first", pubPath, path)
			}
			ref.PublicPath, comment = pubPath, l.Comment
			break
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return KeyRef{}, "", fmt.Errorf("read %s: %w", pubPath, err)
	}
	return ref, comment, nil
}

// keyTypeOf maps a public key to a rotatable KeyType.
func keyTypeOf(pub ssh.PublicKey) (keys.KeyType, error) {
	switch algo := pub.Type(); {
	case strings.HasPrefix(algo, "sk-"):
		return "", errors.New("hardware security keys cannot be rotated by rossh")
	case algo == ssh.KeyAlgoED25519:
		return keys.KeyEd25519, nil
	case algo == ssh.KeyAlgoRSA:
		return keys.KeyRSA, nil
	case strings.HasPrefix(algo, "ecdsa-sha2-"):
		return keys.KeyECDSA, nil
	default:
		return "", fmt.Errorf("keys of type %s cannot be rotated", algo)
	}
}

// checkNoUnfinishedJob refuses to start while another job still depends on
// the same key or staged path.
func (e *Engine) checkNoUnfinishedJob(oldPath, staged string) error {
	jobs, err := e.Store.List()
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if j.State != JobRunning && j.State != JobAwaitingFinalize {
			continue
		}
		if j.OldKey.PrivatePath == oldPath || j.StagedPath == staged {
			return fmt.Errorf("job %s is still rotating %s; finish or revert it first", j.ID, oldPath)
		}
	}
	return nil
}

func signerFromPEM(priv, pass []byte) (ssh.Signer, error) {
	var (
		raw any
		err error
	)
	if len(pass) > 0 {
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(priv, pass)
	} else {
		raw, err = ssh.ParseRawPrivateKey(priv)
	}
	if err != nil {
		return nil, fmt.Errorf("load the new key: %w", err)
	}
	return ssh.NewSignerFromKey(raw)
}

// writeStaged creates the staged private key and its .pub with mode 0600.
// It never overwrites: an existing staged key may be the only key some host
// still accepts.
func writeStaged(staged string, priv, pubLine []byte) error {
	if err := createExclusive(staged, priv); err != nil {
		return err
	}
	if err := createExclusive(staged+".pub", pubLine); err != nil {
		os.Remove(staged)
		return err
	}
	return nil
}

func createExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists, perhaps from an unfinished rotation; rossh never overwrites it. Finish or revert that rotation, or move the file away, then try again", path)
	}
	if err != nil {
		return fmt.Errorf("write the new key: %w", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return fmt.Errorf("write the new key: %w", err)
	}
	return nil
}

// removeStaged deletes a staged key that no persisted job refers to.
func removeStaged(staged string) {
	os.Remove(staged)
	os.Remove(staged + ".pub")
}

func newJobID(now time.Time) (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate job ID: %w", err)
	}
	return appdata.Timestamp(now) + "-" + hex.EncodeToString(b[:]), nil
}

// run is one execution of a job's hosts. Workers share it; mu guards job.
type run struct {
	e   *Engine
	mu  sync.Mutex
	job *Job
}

// host returns a copy of host i.
func (r *run) host(i int) HostJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.job.Hosts[i]
	h.OldLines = append([]string(nil), h.OldLines...)
	h.GrantLines = append([]string(nil), h.GrantLines...)
	return h
}

// update applies f to host i, persists the job and emits an event. A
// non-nil error means the change is in memory but not on disk.
func (r *run) update(i int, f func(h *HostJob)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.job.Hosts[i])
	r.job.Hosts[i].UpdatedAt = r.e.now().UTC()
	return r.saveLocked()
}

// save persists the job and emits an event.
func (r *run) save() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.saveLocked()
}

func (r *run) saveLocked() error {
	err := r.e.Store.Save(r.job)
	if r.e.OnEvent != nil {
		r.e.OnEvent(Event{JobID: r.job.ID, Job: r.job.Clone()})
	}
	return err
}
