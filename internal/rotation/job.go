// Package rotation runs persisted, resumable SSH key rotations.
//
// A rotation is a Job: a new key is generated next to the old one (the live
// key is never touched), the job is written to disk, and then every selected
// host is moved through a verify-before-remove state machine. The new key is
// added, a brand-new connection proves the new key logs in, and only then is
// the old key removed and the new key verified again. The connection that
// edits authorized_keys stays open until that final verification passes, so
// a failure can always be undone. At every step each host accepts at least
// one key the user holds locally.
//
// A remove job (JobKindRemove, see StartRemove) uses the same store, hosts,
// backups and rollback to remove one key from the hosts' authorized_keys,
// behind lockout guards, and never touches local keys.
//
// A grant job (JobKindGrant, see StartGrant) appends other people's public
// keys to the hosts' authorized_keys, one line per key, optionally limited
// by expiry-time and from=, and never changes an existing line.
package rotation

import (
	"time"

	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// HostState is where a host is in the per-host state machine.
type HostState string

const (
	// HostPending: nothing has been done on the host yet.
	HostPending HostState = "pending"
	// HostBackedUp: authorized_keys was backed up on the host.
	HostBackedUp HostState = "backed_up"
	// HostNewAdded: the new key was added but is not proven to log in.
	// Normally the old key is still present; with an error set (a failed
	// final verification) it may not be.
	HostNewAdded HostState = "new_added"
	// HostVerified: a fresh connection logged in with the new key.
	HostVerified HostState = "verified"
	// HostDone: the new key is verified and the old key is removed.
	HostDone HostState = "done"
	// HostPartial: the new key is added and verified, but the old key
	// could not be removed. Safe and retryable.
	HostPartial HostState = "partial"
	// HostFailed: nothing changed, or rossh's own edit was undone. The old
	// key still works.
	HostFailed HostState = "failed"
	// HostUnsupported: rossh cannot rotate keys on this host. Its
	// authorized_keys was not modified.
	HostUnsupported HostState = "unsupported"
	// HostRolledBack: the host was rolled back after the rotation.
	HostRolledBack HostState = "rolled_back"

	// HostRemoving (remove jobs): rossh is removing, or has removed, the
	// key's lines (recorded in OldLines), but no fresh login has proven
	// that the key it logged in with still works. The lines may or may not
	// be in the file; Resume or Retry looks again.
	HostRemoving HostState = "removing"
	// HostSkipped (remove jobs): rossh refused to remove the key from this
	// host, for the reason in Error (a lockout guard, or the key is not in
	// authorized_keys). Its authorized_keys was not modified.
	HostSkipped HostState = "skipped"

	// HostGranting (grant jobs): rossh is adding, or has added, the lines
	// in GrantLines, but has not yet proven that the user can still log
	// in and that the file holds them. Resume or Retry looks again.
	HostGranting HostState = "granting"
	// HostAlreadyPresent (grant jobs): every key was already in
	// authorized_keys with the requested options. Nothing was written.
	HostAlreadyPresent HostState = "already_present"
	// HostPresentDifferent (grant jobs): a key was already in
	// authorized_keys with other options. Nothing was written: rossh
	// never changes an existing line.
	HostPresentDifferent HostState = "present_different"
)

// inProgress reports whether a host was interrupted part-way through the
// state machine, so that Resume should continue it.
func (s HostState) inProgress() bool {
	switch s {
	case HostPending, HostBackedUp, HostNewAdded, HostVerified, HostRemoving, HostGranting:
		return true
	}
	return false
}

// JobState is the lifecycle state of a whole job.
type JobState string

const (
	// JobRunning: hosts are being rotated, or the run was interrupted.
	JobRunning JobState = "running"
	// JobAwaitingFinalize: every host has been run once; the local key
	// has not been replaced yet.
	JobAwaitingFinalize JobState = "awaiting_finalize"
	// JobFinalized: the staged key replaced the live key.
	JobFinalized JobState = "finalized"
	// JobReverted: the whole job was undone.
	JobReverted JobState = "reverted"
	// JobCompleted (remove jobs): every host has been run once. There is
	// nothing to finalise; hosts that are not done can be retried.
	JobCompleted JobState = "completed"
)

// JobKind says what a job does.
type JobKind string

const (
	// JobKindRotate replaces a local key with a new one on every host. A
	// job file without a kind (written by rossh 1.0) is a rotation.
	JobKindRotate JobKind = "rotate"
	// JobKindRemove removes one key (RemoveFingerprint) from the hosts'
	// authorized_keys. It never touches local keys, ssh_config or the
	// agent.
	JobKindRemove JobKind = "remove"
	// JobKindGrant adds public keys (Grant) to the hosts' authorized_keys.
	// It never touches local keys, ssh_config or the agent, and never
	// changes or removes a line it did not add.
	JobKindGrant JobKind = "grant"
)

// KeyRef identifies a local key by path and fingerprint. It never holds key
// material.
type KeyRef struct {
	PrivatePath string       `json:"privatePath"`
	PublicPath  string       `json:"publicPath"`
	Fingerprint string       `json:"fingerprint"`
	Type        keys.KeyType `json:"type"`
}

// HostJob is the per-host record of a job.
type HostJob struct {
	HostID   string    `json:"hostId"`
	Alias    string    `json:"alias"`
	Endpoint string    `json:"endpoint"`
	State    HostState `json:"state"`
	// BackupPath is the remote backup of authorized_keys, relative to the
	// login directory, or "" if none was made.
	BackupPath string `json:"backupPath"`
	// OldLines are the exact raw lines of the old key (for a remove job,
	// of the key being removed) that were, or are about to be, removed, in
	// file order.
	OldLines []string `json:"oldLines"`
	// OldLineIndex is the index of the first old line in the file.
	OldLineIndex int `json:"oldLineIndex"`
	// OldLineIndexes (remove jobs) is the index of each of OldLines in the
	// file they were removed from, so they can be put back where they were.
	OldLineIndexes []int `json:"oldLineIndexes,omitempty"`
	// VerifiedWith (remove jobs) is the fingerprint of the key the editing
	// session logged in with, which must log in on its own after the
	// removal.
	VerifiedWith string `json:"verifiedWith,omitempty"`
	// NewLine is the exact line added for the new key.
	NewLine string `json:"newLine"`
	// Error describes the last failure, or why the host is unsupported.
	Error string `json:"error"`
	// KeptNewKey is set when the host was rolled back after finalisation:
	// the old line was put back and the new one kept, so it trusts both.
	KeptNewKey bool `json:"keptNewKey"`

	// GrantLines (grant jobs) are the exact lines rossh appends, or has
	// appended, to the file, in order. Lines of keys that were already
	// present are never among them, so a rollback never removes them.
	GrantLines []string `json:"grantLines,omitempty"`
	// GrantPresent (grant jobs) lists the fingerprints of the keys that
	// were already in the file with the requested options.
	GrantPresent []string `json:"grantPresent,omitempty"`
	// GrantNoFinalEOL and GrantBaseSHA256 (grant jobs) describe the file
	// before the lines were appended: whether its last line lacked a line
	// ending, and the SHA-256 (hex) of its bytes. They let rossh tell its
	// own append apart from other changes and undo it exactly.
	GrantNoFinalEOL bool   `json:"grantNoFinalEol,omitempty"`
	GrantBaseSHA256 string `json:"grantBaseSha256,omitempty"`
	// ServerVersion (grant jobs) is the SSH version string the server
	// reported, such as "SSH-2.0-OpenSSH_9.6p1".
	ServerVersion string    `json:"serverVersion,omitempty"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

// Config edit statuses of a FinalizeRecord.
const (
	// ConfigUnchanged: ssh_config needed no edits.
	ConfigUnchanged = "unchanged"
	// ConfigApplying: the edits in ConfigEdits are being applied; seen
	// only after an interruption.
	ConfigApplying = "applying"
	// ConfigApplied: the edits in ConfigEdits were applied.
	ConfigApplied = "applied"
	// ConfigManual: the config has Match blocks; nothing was edited and
	// ManualInstructions says what to add by hand.
	ConfigManual = "manual"
	// ConfigFailed: applying the edits failed (ConfigError). ConfigEdits
	// lists the edits still in place, if any, and ManualInstructions
	// the ones to make by hand.
	ConfigFailed = "failed"
)

// FinalizeRecord describes the local finalisation of a job. It is saved
// before the first local change, so an interrupted finalisation can be
// finished, or reverted, from it.
type FinalizeRecord struct {
	// ArchiveDir holds the old key pair. It is cleared when the archived
	// key is deleted.
	ArchiveDir      string `json:"archiveDir"`
	LivePrivatePath string `json:"livePrivatePath"`
	// ConfigStatus is one of the Config* constants, or "" before the
	// config step.
	ConfigStatus  string            `json:"configStatus"`
	ConfigEdits   []sshconfig.Edit  `json:"configEdits"`
	ConfigBackups map[string]string `json:"configBackups"`
	ConfigError   string            `json:"configError"`
	// ConfigUnrestored maps config files that still hold edits after a
	// failed apply to their backups ("" for a file rossh created).
	ConfigUnrestored   map[string]string `json:"configUnrestored"`
	ManualInstructions string            `json:"manualInstructions"`
	// ConfigReverted records that a revert ran on ConfigEdits; reverting
	// is not idempotent, so it runs at most once.
	ConfigReverted    bool   `json:"configReverted"`
	ConfigRevertError string `json:"configRevertError"`
	// AgentUpdated: the old key was loaded in ssh-agent and the new key
	// was added in its place.
	AgentUpdated bool     `json:"agentUpdated"`
	AgentError   string   `json:"agentError"`
	Forced       bool     `json:"forced"`
	ForcedHosts  []string `json:"forcedHosts"`
	// ForcedAccounts are the IDs of the account targets that were not
	// done when the rotation was finished with force: they may still hold
	// only the old key. Absent in jobs without account targets.
	ForcedAccounts []string `json:"forcedAccounts,omitempty"`
	// DeletedArchiveDir is where the archived key was, once it has been
	// deleted (or its deletion started).
	DeletedArchiveDir string `json:"deletedArchiveDir"`
}

// Job is a persisted rotation of one local key across a set of hosts. It
// holds fingerprints, paths and public keys only: never private key material
// or passphrases.
type Job struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	// Kind is JobKindRotate, JobKindRemove or JobKindGrant. Store.Load
	// turns a missing kind into JobKindRotate.
	Kind  JobKind  `json:"kind"`
	State JobState `json:"state"`
	// RemoveFingerprint (remove jobs) is the key being removed.
	RemoveFingerprint string `json:"removeFingerprint,omitempty"`
	// OldKey, NewType, NewBits, StagedPath, NewFingerprint,
	// NewAuthorizedLine, Finalize and RevertedKeyDir describe a rotation
	// and are empty in a remove job.
	OldKey  KeyRef       `json:"oldKey"`
	NewType keys.KeyType `json:"newType"`
	NewBits int          `json:"newBits"`
	// StagedPath is where the new private key waits until finalisation:
	// "<old private path>.rossh-new".
	StagedPath     string `json:"stagedPath"`
	NewFingerprint string `json:"newFingerprint"`
	// NewAuthorizedLine is the new public key in authorized_keys format.
	NewAuthorizedLine string    `json:"newAuthorizedLine"`
	Hosts             []HostJob `json:"hosts"`
	// Accounts (rotations) are the Git hosting and cloud accounts whose
	// key lists the run updates, next to Hosts, with the same states (see
	// AccountJob). They are recorded before any account is changed. Job
	// files without them (written before accounts could be targets) load
	// unchanged, and their accounts are updated after the rotation is
	// finished instead (GitReplacements and CloudReplacements).
	Accounts []AccountJob    `json:"accounts,omitempty"`
	Finalize *FinalizeRecord `json:"finalize"`
	// RevertedKeyDir is where RevertJob moved the new key pair.
	RevertedKeyDir string `json:"revertedKeyDir"`
	// Reason and ReasonNote record why the rotation was started (see
	// StartRequest). They are local records and never leave this machine.
	Reason     string `json:"reason"`
	ReasonNote string `json:"reasonNote"`
	// GitReplacements (rotations) record, per Git hosting account, the
	// replacement of the old key with the new one after the rotation (see
	// RecordGitReplacement). Job files without it (rossh 1.0) load
	// unchanged. They never hold a token.
	GitReplacements []gitprov.Replacement `json:"gitReplacements,omitempty"`
	// CloudReplacements (rotations) record, per cloud account, the
	// replacement of the old key with the new one in the account's key
	// list (see RecordCloudReplacement). Optional like GitReplacements;
	// they never hold a credential.
	CloudReplacements []cloud.Replacement `json:"cloudReplacements,omitempty"`
	// Grant (grant jobs) describes the keys added and their options.
	Grant *GrantRecord `json:"grant,omitempty"`
}

// Clone returns a deep copy of j.
func (j *Job) Clone() *Job {
	if j == nil {
		return nil
	}
	c := *j
	c.Hosts = make([]HostJob, len(j.Hosts))
	for i, h := range j.Hosts {
		h.OldLines = append([]string(nil), h.OldLines...)
		h.OldLineIndexes = append([]int(nil), h.OldLineIndexes...)
		h.GrantLines = append([]string(nil), h.GrantLines...)
		h.GrantPresent = append([]string(nil), h.GrantPresent...)
		c.Hosts[i] = h
	}
	if j.Finalize != nil {
		f := *j.Finalize
		f.ConfigEdits = append([]sshconfig.Edit(nil), f.ConfigEdits...)
		if f.ConfigBackups != nil {
			f.ConfigBackups = make(map[string]string, len(j.Finalize.ConfigBackups))
			for k, v := range j.Finalize.ConfigBackups {
				f.ConfigBackups[k] = v
			}
		}
		f.ForcedHosts = append([]string(nil), f.ForcedHosts...)
		if f.ForcedAccounts != nil {
			f.ForcedAccounts = append([]string(nil), f.ForcedAccounts...)
		}
		if f.ConfigUnrestored != nil {
			f.ConfigUnrestored = make(map[string]string, len(j.Finalize.ConfigUnrestored))
			for k, v := range j.Finalize.ConfigUnrestored {
				f.ConfigUnrestored[k] = v
			}
		}
		c.Finalize = &f
	}
	if j.Accounts != nil {
		c.Accounts = make([]AccountJob, len(j.Accounts))
		for i, a := range j.Accounts {
			c.Accounts[i] = a.Clone()
		}
	}
	if j.GitReplacements != nil {
		c.GitReplacements = make([]gitprov.Replacement, len(j.GitReplacements))
		for i, r := range j.GitReplacements {
			c.GitReplacements[i] = r.Clone()
		}
	}
	if j.CloudReplacements != nil {
		c.CloudReplacements = make([]cloud.Replacement, len(j.CloudReplacements))
		for i, r := range j.CloudReplacements {
			c.CloudReplacements[i] = r.Clone()
		}
	}
	c.Grant = j.Grant.Clone()
	return &c
}

// IsRemove reports whether j is a remove job.
func (j *Job) IsRemove() bool { return j.Kind == JobKindRemove }

// IsGrant reports whether j is a grant job.
func (j *Job) IsGrant() bool { return j.Kind == JobKindGrant }

// IsRotate reports whether j is a rotation (a job without a kind, written
// by rossh 1.0, is one).
func (j *Job) IsRotate() bool { return j.Kind == JobKindRotate || j.Kind == "" }

// AccountIndex returns the index of accountID in j.Accounts, or -1. An
// account with an index is a target of the rotation: the run updates it,
// and ReplaceOnAccount and ReplaceOnCloudAccount refuse it.
func (j *Job) AccountIndex(accountID string) int {
	for i, a := range j.Accounts {
		if a.AccountID == accountID {
			return i
		}
	}
	return -1
}

// hostIndex returns the index of hostID in j.Hosts, or -1.
func (j *Job) hostIndex(hostID string) int {
	for i, h := range j.Hosts {
		if h.HostID == hostID {
			return i
		}
	}
	return -1
}
