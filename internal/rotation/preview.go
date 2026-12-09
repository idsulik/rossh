package rotation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// NewKeyPlaceholder stands for the new public key in previewed lines: the
// key is generated only when the rotation starts.
const NewKeyPlaceholder = "<new public key>"

// PreviewOutcome is what a rotation is expected to do on one host.
type PreviewOutcome string

const (
	// PreviewChange: the old key is in authorized_keys; the new key's line
	// is added after the first old line and the old lines are removed.
	PreviewChange PreviewOutcome = "change"
	// PreviewSkip: the old key is not in authorized_keys; the host is left
	// unchanged and marked unsupported.
	PreviewSkip PreviewOutcome = "skip"
	// PreviewUnsupported: the last probe found a reason rossh cannot edit
	// this host's keys.
	PreviewUnsupported PreviewOutcome = "unsupported"
	// PreviewUnknown: there is no usable read of the file (not probed yet,
	// or the probe failed); Start reads it and decides then.
	PreviewUnknown PreviewOutcome = "unknown"
)

// Kinds of PreviewLine.
const (
	PreviewKeep   = "keep"
	PreviewAdd    = "add"
	PreviewRemove = "remove"
)

// PreviewLine is one key line of a previewed authorized_keys file.
type PreviewLine struct {
	// Kind is PreviewKeep, PreviewAdd or PreviewRemove.
	Kind string `json:"kind"`
	// Text is the exact line; an added line holds NewKeyPlaceholder where
	// the new key's type and data go.
	Text string `json:"text"`
}

// PreviewHost is the predicted change on one host.
type PreviewHost struct {
	HostID  string         `json:"hostId"`
	Alias   string         `json:"alias"`
	Outcome PreviewOutcome `json:"outcome"`
	// Reason explains a PreviewSkip, PreviewUnsupported or PreviewUnknown
	// outcome.
	Reason string `json:"reason"`
	// Lines are the key lines of authorized_keys in file order, as they
	// would be after the rotation, with the removed old lines kept in
	// place and marked. Comments and blank lines are not listed; they are
	// never changed.
	Lines []PreviewLine `json:"lines"`
	// Added and Removed count the added and removed lines.
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// Preview config outcomes, in PreviewLocal.ConfigStatus.
const (
	// PreviewConfigUnchanged: ssh_config needs no change.
	PreviewConfigUnchanged = "unchanged"
	// PreviewConfigEdits: Finalize would make ConfigEdits.
	PreviewConfigEdits = "edits"
	// PreviewConfigManual: the files involved contain Match blocks, so
	// Finalize would give ManualInstructions instead of editing.
	PreviewConfigManual = "manual"
	// PreviewConfigError: ssh_config could not be read or planned.
	PreviewConfigError = "error"
)

// PreviewLocal is what would change on this computer.
type PreviewLocal struct {
	// StagedPath is where the new private key waits while the hosts are
	// rotated.
	StagedPath string `json:"stagedPath"`
	// LivePath is where the new key goes when the rotation is finished:
	// the old path, or a new name after a type change of an id_rsa,
	// id_ecdsa or id_dsa key.
	LivePath string `json:"livePath"`
	// Moves reports whether LivePath differs from the old key's path.
	Moves bool `json:"moves"`
	// ArchiveDir is where the old key pair would be archived if the
	// rotation were finished now (the timestamp is taken when it is).
	ArchiveDir string `json:"archiveDir"`
	// ConfigStatus is one of the PreviewConfig* values.
	ConfigStatus       string           `json:"configStatus"`
	ConfigEdits        []sshconfig.Edit `json:"configEdits"`
	ManualInstructions string           `json:"manualInstructions"`
	ConfigError        string           `json:"configError"`
	// ManualHosts are the rossh-managed hosts whose identity file would
	// follow the key to LivePath.
	ManualHosts []string `json:"manualHosts"`
}

// Preview is a dry run of a rotation: what Start and Finalize would change,
// computed without changing anything or connecting anywhere.
type Preview struct {
	KeyPath        string        `json:"keyPath"`
	OldFingerprint string        `json:"oldFingerprint"`
	OldType        keys.KeyType  `json:"oldType"`
	NewType        keys.KeyType  `json:"newType"`
	Hosts          []PreviewHost `json:"hosts"`
	// Accounts are every configured account as a target of this rotation
	// (see AccountPlan): the selected ones with what the run would do
	// there, and the others with whether they could be selected and why
	// not. Engine.Preview leaves it empty; the caller, which can list the
	// accounts, fills it in with AddAccounts.
	Accounts []AccountPlan `json:"accounts"`
	Local    PreviewLocal  `json:"local"`
	// Warnings are problems that would stop Start or need attention.
	Warnings []string `json:"warnings"`
	// ReadAt is when the probe whose reads the preview uses ended. Preview
	// leaves it zero; the caller, which knows the probe, sets it.
	ReadAt time.Time `json:"readAt"`
}

// Preview predicts what rotating req.KeyPath on req.HostIDs would change,
// from m, the latest probe of the hosts. It writes nothing, opens no
// connection and does not ask for passphrases: per host it derives the
// lines Start would add and remove from the probe's read of
// authorized_keys, and locally the new key's path, the archive and the
// ssh_config edits that Finalize would plan (assuming every host whose file
// holds the old key ends up done). Start reads every file again, so the
// actual change follows the files as they are then.
func (e *Engine) Preview(ctx context.Context, req StartRequest, m probe.Matrix) (Preview, error) {
	if e.Hosts == nil {
		return Preview{}, errors.New("rotation: Engine needs Hosts")
	}
	if req.KeyPath == "" {
		return Preview{}, errors.New("no key selected")
	}
	if len(req.HostIDs) == 0 && len(dedup(req.AccountIDs)) == 0 {
		return Preview{}, errors.New("no hosts or accounts selected")
	}
	newType := req.NewType
	if newType == "" {
		newType = keys.KeyEd25519
	}
	switch newType {
	case keys.KeyEd25519, keys.KeyRSA, keys.KeyECDSA:
	default:
		return Preview{}, fmt.Errorf("unsupported key type %q", newType)
	}
	selected, err := e.selectHosts(req.HostIDs)
	if err != nil {
		return Preview{}, err
	}
	oldPath, err := filepath.Abs(req.KeyPath)
	if err != nil {
		return Preview{}, fmt.Errorf("resolve key path: %w", err)
	}
	var old *keys.LocalKey
	for i := range m.Keys {
		if p, err := filepath.Abs(m.Keys[i].PrivatePath); err == nil && p == oldPath {
			old = &m.Keys[i]
			break
		}
	}
	switch {
	case old == nil || old.Fingerprint == "":
		return Preview{}, fmt.Errorf("%s is not among the scanned keys; rescan and try again", oldPath)
	case old.Hardware:
		return Preview{}, errors.New("hardware security keys cannot be rotated by rossh")
	case old.Type == keys.KeyUnsupported || old.Type == "":
		return Preview{}, fmt.Errorf("keys of this type cannot be rotated")
	}
	if err := ctx.Err(); err != nil {
		return Preview{}, err
	}

	now := e.now()
	staged := oldPath + StagedSuffix
	p := Preview{
		KeyPath:        oldPath,
		OldFingerprint: old.Fingerprint,
		OldType:        old.Type,
		NewType:        newType,
		Hosts:          []PreviewHost{},
		Accounts:       []AccountPlan{},
		Warnings:       []string{},
	}
	if e.Store != nil {
		if err := e.checkNoUnfinishedJob(oldPath, staged); err != nil {
			p.Warnings = append(p.Warnings, err.Error())
		}
	}

	results := make(map[string]probe.HostResult, len(m.Hosts))
	for _, r := range m.Hosts {
		results[r.HostID] = r
	}
	job := &Job{
		OldKey:     KeyRef{PrivatePath: oldPath, PublicPath: old.PublicPath, Fingerprint: old.Fingerprint, Type: old.Type},
		NewType:    newType,
		StagedPath: staged,
	}
	for _, h := range selected {
		r, ok := results[h.ID]
		var rp *probe.HostResult
		if ok {
			rp = &r
		}
		ph := PreviewHostLines(h.ID, h.Alias, rp, old.Fingerprint, newType, req.Bits, now)
		p.Hosts = append(p.Hosts, ph)
		if ph.Outcome == PreviewChange {
			job.Hosts = append(job.Hosts, HostJob{HostID: h.ID, Alias: h.Alias, Endpoint: h.Endpoint, State: HostDone})
		}
	}

	p.Local, err = e.previewLocal(job, now)
	if err != nil {
		return Preview{}, err
	}
	return p, nil
}

// previewLocal plans the local side of Finalize for job, whose Hosts are
// the hosts expected to be done, without changing anything. It uses
// Finalize's own planning: livePath, freeName and finalizer.planConfig.
func (e *Engine) previewLocal(job *Job, now time.Time) (PreviewLocal, error) {
	old := job.OldKey.PrivatePath
	live, err := livePath(job, now)
	if err != nil {
		return PreviewLocal{}, err
	}
	l := PreviewLocal{
		StagedPath:   job.StagedPath,
		LivePath:     live,
		Moves:        live != old,
		ConfigStatus: PreviewConfigUnchanged,
		ConfigEdits:  []sshconfig.Edit{},
		ManualHosts:  []string{},
	}
	if e.SSHDir != "" {
		if l.ArchiveDir, err = freeName(filepath.Join(e.SSHDir, archiveDirName, appdata.Timestamp(now)), "-%d"); err != nil {
			return PreviewLocal{}, err
		}
	}
	if !l.Moves {
		return l, nil
	}

	if e.SSHConfigPath != "" {
		f := &finalizer{e: e, job: job, rec: &FinalizeRecord{LivePrivatePath: live}}
		edits, err := f.planConfig()
		switch {
		case errors.Is(err, sshconfig.ErrHasMatch):
			l.ConfigStatus, l.ManualInstructions = PreviewConfigManual, sshconfig.ManualInstructions(edits)
		case err != nil:
			l.ConfigStatus, l.ConfigError = PreviewConfigError, err.Error()
		case len(edits) > 0:
			l.ConfigStatus, l.ConfigEdits = PreviewConfigEdits, edits
		}
	}

	if e.Manual != nil {
		manual, err := e.Manual.List()
		if err != nil {
			return PreviewLocal{}, err
		}
		for _, h := range manual {
			if h.IdentityFile != "" && sameKeyPath(h.IdentityFile, old) {
				name := h.Alias
				if name == "" {
					name = h.HostName
				}
				l.ManualHosts = append(l.ManualHosts, name)
			}
		}
	}
	return l, nil
}

// PreviewHostLines predicts the change Start would make to one host's
// authorized_keys from r, the host's latest probe result (nil if it has
// none): the new key's line goes right after the first line of the old key
// (oldFP), with the same options and the next rossh comment, and every
// line of the old key is removed (hoststep's addNewKey and
// verifyAndRemove).
func PreviewHostLines(hostID, alias string, r *probe.HostResult, oldFP string, newType keys.KeyType, bits int, now time.Time) PreviewHost {
	ph := PreviewHost{HostID: hostID, Alias: alias, Lines: []PreviewLine{}}
	switch {
	case r == nil:
		ph.Outcome, ph.Reason = PreviewUnknown, "Not scanned yet. Start reads authorized_keys and decides then."
		return ph
	case r.Unsupported != "":
		ph.Outcome, ph.Reason = PreviewUnsupported, r.Unsupported
		return ph
	case r.Error != "":
		ph.Outcome, ph.Reason = PreviewUnknown, "authorized_keys could not be read at the last scan: "+r.Error
		return ph
	}

	added := false
	for _, k := range r.Keys {
		text := k.Line
		if text == "" {
			text = k.Fingerprint
		}
		if k.Fingerprint != oldFP {
			ph.Lines = append(ph.Lines, PreviewLine{Kind: PreviewKeep, Text: text})
			continue
		}
		ph.Lines = append(ph.Lines, PreviewLine{Kind: PreviewRemove, Text: text})
		ph.Removed++
		if !added {
			ph.Lines = append(ph.Lines, PreviewLine{Kind: PreviewAdd, Text: newKeyLine(k.Options, newType, bits, authkeys.NextComment(k.Comment, now))})
			ph.Added++
			added = true
		}
	}
	if !added {
		ph.Outcome, ph.Reason = PreviewSkip, errOldKeyMissing.Error()+"; the host is left unchanged"
		return ph
	}
	ph.Outcome = PreviewChange
	return ph
}

// newKeyLine renders the new key's authorized_keys line as
// authkeys.FormatLine would, with NewKeyPlaceholder for the key data.
func newKeyLine(options string, t keys.KeyType, bits int, comment string) string {
	line := keyAlgorithm(t, bits) + " " + NewKeyPlaceholder
	if options != "" {
		line = options + " " + line
	}
	if comment != "" {
		line += " " + comment
	}
	return line
}

// keyAlgorithm is the SSH algorithm name of a generated key of type t.
func keyAlgorithm(t keys.KeyType, bits int) string {
	switch t {
	case keys.KeyRSA:
		return "ssh-rsa"
	case keys.KeyECDSA:
		switch bits {
		case 384, 521:
			return fmt.Sprintf("ecdsa-sha2-nistp%d", bits)
		}
		return "ecdsa-sha2-nistp256"
	default:
		return "ssh-ed25519"
	}
}

// sameKeyPath compares an identity file setting with a key path the way
// ManualStore.ReplaceIdentity does: after expanding "~" and cleaning.
func sameKeyPath(setting, path string) bool {
	if setting == "~" || strings.HasPrefix(setting, "~/") || strings.HasPrefix(setting, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			if setting == "~" {
				setting = home
			} else {
				setting = filepath.Join(home, setting[2:])
			}
		}
	}
	return filepath.Clean(setting) == filepath.Clean(path)
}
