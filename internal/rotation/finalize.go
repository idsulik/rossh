package rotation

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// ErrNotAllHostsDone is returned by Finalize without force while some host
// is not done (see unfinishedHosts). The UI matches its text.
var ErrNotAllHostsDone = errors.New("some hosts are not done; use force to finish anyway")

const (
	// archiveDirName is the directory under ~/.ssh that holds archived keys.
	archiveDirName = "rossh-archive"
	// revertedDirName is where RevertJob puts the new key, inside the
	// job's archive directory.
	revertedDirName = "reverted-new"
)

// typedNames are key file names that encode the key type. Only these move
// to a new name when the type changes (design §5.4.1).
var typedNames = map[string]bool{"id_rsa": true, "id_ecdsa": true, "id_dsa": true}

// Finalize replaces the local key with the new one once the hosts trust it
// (design §5.4 step 4 and §5.4.1):
//
//   - Without force, every host must be done (design §5.4 step 4), except
//     hosts that are unsupported because the old key was not in their
//     authorized_keys. Host states are checked here whatever the job state
//     says. With force the other hosts (rolled back, otherwise unsupported,
//     failed, partial or interrupted) are recorded in ForcedHosts: they may
//     still need the old key, which stays in the archive. Account targets
//     count the same way (see unfinishedAccounts): with force, the ones
//     that are not done are recorded in ForcedAccounts, since they may
//     still hold only the old key.
//   - The old key pair is archived in ~/.ssh/rossh-archive/<ts>/ (0700/0600)
//     and the staged key moves to the live path: the old path, or for a type
//     change of an id_rsa/id_ecdsa/id_dsa key, ~/.ssh/id_<type> if free and
//     otherwise ~/.ssh/id_<type>_rossh_<YYYYMMDD> (in the old key's
//     directory).
//   - When the live path differs from the old path, ssh_config gets the
//     additive IdentityFile edits (or, with Match blocks, instructions to
//     make them by hand) and manual hosts follow the key.
//   - If the old key is loaded in ssh-agent, the new key takes its place.
//
// The plan (archive and live paths) is saved before the first local change,
// and every step checks what is on disk, so calling Finalize again after an
// interruption finishes the job; the decision to finish stands, so force no
// longer matters then. At every moment the old key exists at its
// path or in the archive and the new key at the staged or the live path.
//
// If editing ssh_config fails, the job is still finalised: the error is
// recorded with instructions and returned.
func (e *Engine) Finalize(ctx context.Context, jobID string, force bool) error {
	if err := e.checkLocal(); err != nil {
		return err
	}
	if err := e.acquire(jobID); err != nil {
		return err
	}
	defer e.release(jobID)

	job, err := e.Store.Load(jobID)
	if err != nil {
		return err
	}
	if err := job.checkKind(); err != nil {
		return err
	}
	if !job.IsRotate() {
		return fmt.Errorf("%w: job %s is a %s job and has no local key to finalise; it is complete when its hosts are done", ErrNotApplicable, job.ID, job.Kind)
	}
	if job.State != JobAwaitingFinalize {
		return fmt.Errorf("job %s is %s and cannot be finished", job.ID, job.State)
	}
	r := &run{e: e, job: job}
	if job.Finalize == nil {
		if err := e.planFinalize(ctx, r, force); err != nil {
			return err
		}
		if err := e.step("planned"); err != nil {
			return err
		}
	}
	f := &finalizer{e: e, r: r, job: job, rec: job.Finalize}
	return f.finish(ctx)
}

// unfinishedHosts returns the hosts that keep Finalize from finishing
// without force: every host that is not done, except one that is
// unsupported because the old key was not in its authorized_keys (it never
// trusted the old key, so replacing it locally changes nothing for it).
// Rolled-back, otherwise unsupported, failed, partial and interrupted hosts
// are all included.
func unfinishedHosts(job *Job) []HostJob {
	var out []HostJob
	for _, h := range job.Hosts {
		switch {
		case h.State == HostDone:
		case h.State == HostUnsupported && h.Error == errOldKeyMissing.Error():
		default:
			out = append(out, h)
		}
	}
	return out
}

func (e *Engine) planFinalize(ctx context.Context, r *run, force bool) error {
	job := r.job
	notDone := unfinishedHosts(job)
	accNotDone := unfinishedAccounts(job)
	if len(notDone)+len(accNotDone) > 0 && !force {
		var names []string
		for _, h := range notDone {
			names = append(names, h.Alias)
		}
		for _, a := range accNotDone {
			names = append(names, a.Name+" (account)")
		}
		var reason error = ErrNotAllHostsDone
		if len(job.Accounts) > 0 {
			reason = notAllTargetsDone{}
		}
		return fmt.Errorf("%w: %s", reason, strings.Join(names, ", "))
	}

	old := job.OldKey.PrivatePath
	if fp, err := e.keyFingerprint(ctx, old); err != nil {
		return fmt.Errorf("read the key to replace: %w", err)
	} else if fp != job.OldKey.Fingerprint {
		return fmt.Errorf("%s is no longer the key this job rotated; rossh will not replace it", old)
	}
	if fp, err := fileFingerprint(job.StagedPath); err != nil {
		return fmt.Errorf("read the new key: %w", err)
	} else if fp != job.NewFingerprint {
		return fmt.Errorf("%s is not the new key of job %s", job.StagedPath, job.ID)
	}

	now := e.now()
	archive, err := freeName(filepath.Join(e.SSHDir, archiveDirName, appdata.Timestamp(now)), "-%d")
	if err != nil {
		return err
	}
	live, err := livePath(job, now)
	if err != nil {
		return err
	}
	rec := &FinalizeRecord{ArchiveDir: archive, LivePrivatePath: live, Forced: len(notDone)+len(accNotDone) > 0}
	for _, h := range notDone {
		rec.ForcedHosts = append(rec.ForcedHosts, h.HostID)
	}
	for _, a := range accNotDone {
		rec.ForcedAccounts = append(rec.ForcedAccounts, a.AccountID)
	}
	job.Finalize = rec
	return r.save()
}

// keyFingerprint is fileFingerprint, falling back to loading the key through
// the keyring (which may ask for its passphrase) when the file alone does
// not tell.
func (e *Engine) keyFingerprint(ctx context.Context, p string) (string, error) {
	fp, err := fileFingerprint(p)
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return fp, err
	}
	s, serr := e.Keyring.Signer(ctx, p)
	if serr != nil {
		return "", errors.Join(err, serr)
	}
	return ssh.FingerprintSHA256(s.PublicKey()), nil
}

// livePath is where the new key goes (design §5.4.1).
func livePath(job *Job, now time.Time) (string, error) {
	old := job.OldKey.PrivatePath
	if job.NewType == job.OldKey.Type || !typedNames[filepath.Base(old)] {
		return old, nil
	}
	def := filepath.Join(filepath.Dir(old), "id_"+string(job.NewType))
	if free, err := pairFree(def); err != nil || free {
		return def, err
	}
	return freePair(def + "_rossh_" + now.UTC().Format("20060102"))
}

// pairFree reports whether neither p nor p.pub exists.
func pairFree(p string) (bool, error) {
	for _, q := range []string{p, p + ".pub"} {
		if ok, err := exists(q); err != nil || ok {
			return false, err
		}
	}
	return true, nil
}

func freePair(p string) (string, error) {
	for i := 1; i < 100; i++ {
		cand := p
		if i > 1 {
			cand = fmt.Sprintf("%s_%d", p, i)
		}
		if free, err := pairFree(cand); err != nil || free {
			return cand, err
		}
	}
	return "", fmt.Errorf("no free name for the new key next to %s", p)
}

// freeName returns p, or p with suffix (a format for a counter) appended,
// whichever does not exist yet.
func freeName(p, suffix string) (string, error) {
	for i := 1; i < 100; i++ {
		cand := p
		if i > 1 {
			cand = p + fmt.Sprintf(suffix, i)
		}
		if ok, err := exists(cand); err != nil || !ok {
			return cand, err
		}
	}
	return "", fmt.Errorf("no free name for %s", p)
}

// archived returns where the archive holds the file p.
func (rec *FinalizeRecord) archived(p string) string {
	return filepath.Join(rec.ArchiveDir, filepath.Base(p))
}

// finalizer runs the local steps of one Finalize call.
type finalizer struct {
	e    *Engine
	r    *run
	job  *Job
	rec  *FinalizeRecord
	warn error // a config problem to report once the job is finalised
}

func (f *finalizer) old() string  { return f.job.OldKey.PrivatePath }
func (f *finalizer) live() string { return f.rec.LivePrivatePath }

func (f *finalizer) finish(ctx context.Context) error {
	steps := []struct {
		name string
		do   func(context.Context) error
	}{
		{"archived-public", f.archivePublic},
		{"archived-private", f.archivePrivate},
		{"installed-private", f.installPrivate},
		{"installed-public", f.installPublic},
		{"removed-old", f.removeOld},
		{"config", f.editConfig},
		{"manual", f.updateManual},
		{"agent", f.updateAgent},
	}
	for _, s := range steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.do(ctx); err != nil {
			return err
		}
		if err := f.e.step(s.name); err != nil {
			return err
		}
	}
	f.updateKeyring()
	f.job.State = JobFinalized
	if err := f.r.save(); err != nil {
		return err
	}
	return f.warn
}

// archivePublic copies the old .pub into the archive. It goes first: an
// encrypted key in an older format is recognised by its .pub.
func (f *finalizer) archivePublic(context.Context) error {
	if err := f.makeArchiveDir(); err != nil {
		return err
	}
	pub := f.job.OldKey.PublicPath
	if pub == "" {
		return nil
	}
	dst := f.rec.archived(pub)
	switch ok, err := exists(dst); {
	case err != nil:
		return err
	case ok:
		if !holdsPub(dst, f.job.OldKey.Fingerprint) {
			return fmt.Errorf("%s is not the old public key", dst)
		}
		return nil
	}
	switch ok, err := exists(pub); {
	case err != nil:
		return err
	case !ok:
		return nil // there is no .pub to keep
	case !holdsPub(pub, f.job.OldKey.Fingerprint):
		return fmt.Errorf("%s does not match the key being archived; move it away and finish again", pub)
	}
	return copyFile(pub, dst)
}

func (f *finalizer) makeArchiveDir() error {
	if err := os.MkdirAll(f.e.SSHDir, 0o700); err != nil {
		return err
	}
	if err := mkdirPrivate(filepath.Dir(f.rec.ArchiveDir)); err != nil {
		return err
	}
	return mkdirPrivate(f.rec.ArchiveDir)
}

// archivePrivate copies the old private key into the archive. The original
// stays in place until the new key replaces it, so it is never missing.
func (f *finalizer) archivePrivate(ctx context.Context) error {
	oldFP := f.job.OldKey.Fingerprint
	dst := f.rec.archived(f.old())
	switch ok, err := exists(dst); {
	case err != nil:
		return err
	case ok:
		// copyFile renames a complete, verified copy into place, so an
		// existing file is complete.
		if fp, err := fileFingerprint(dst); err == nil && fp != oldFP {
			return fmt.Errorf("%s is not the old key", dst)
		}
		return nil
	}
	if fp, err := f.e.keyFingerprint(ctx, f.old()); err != nil || fp != oldFP {
		return fmt.Errorf("%s no longer holds the old key (%v); it cannot be archived", f.old(), err)
	}
	return copyFile(f.old(), dst)
}

// archivedPrivate reports whether the archive holds the old private key.
func (f *finalizer) archivedPrivate() bool {
	ok, err := exists(f.rec.archived(f.old()))
	return err == nil && ok
}

// installPrivate moves the staged key to the live path.
func (f *finalizer) installPrivate(context.Context) error {
	staged, live := f.job.StagedPath, f.live()
	ok, err := exists(staged)
	if err != nil {
		return err
	}
	if !ok {
		if !holds(live, f.job.NewFingerprint) {
			return fmt.Errorf("the new key is neither at %s nor at %s", staged, live)
		}
		return nil // moved by an earlier run
	}
	if !holds(staged, f.job.NewFingerprint) {
		return fmt.Errorf("%s is not the new key of job %s", staged, f.job.ID)
	}
	if live == f.old() {
		// The old key is replaced in one rename, and only once its
		// archived copy exists.
		if !f.archivedPrivate() {
			return fmt.Errorf("the old key is not archived; %s was not replaced", live)
		}
	} else if taken, err := exists(live); err != nil || taken {
		if err == nil {
			err = fmt.Errorf("%s already exists; rossh does not overwrite it", live)
		}
		return err
	}
	return rename(staged, live)
}

// installPublic moves the staged .pub next to the live key.
func (f *finalizer) installPublic(context.Context) error {
	sp, lp := f.job.StagedPath+".pub", f.live()+".pub"
	ok, err := exists(sp)
	if err != nil || !ok {
		return err
	}
	if taken, err := exists(lp); err != nil {
		return err
	} else if taken {
		archivedPub := f.job.OldKey.PublicPath != "" && lp == f.job.OldKey.PublicPath
		if archivedPub {
			if ok, err := exists(f.rec.archived(lp)); err != nil || !ok {
				return fmt.Errorf("the old public key is not archived; %s was not replaced (%v)", lp, err)
			}
		} else if !holdsPub(lp, f.job.NewFingerprint) {
			return fmt.Errorf("%s already exists; rossh does not overwrite it", lp)
		}
	}
	return rename(sp, lp)
}

// removeOld removes the old key pair from its path once it is archived and
// the new key lives elsewhere.
func (f *finalizer) removeOld(context.Context) error {
	if f.live() == f.old() {
		return nil
	}
	oldFP := f.job.OldKey.Fingerprint
	if holds(f.old(), oldFP) {
		if !f.archivedPrivate() {
			return fmt.Errorf("the old key is not archived; %s was not removed", f.old())
		}
		if err := removeIfExists(f.old()); err != nil {
			return err
		}
	}
	if pub := f.job.OldKey.PublicPath; pub != "" && holdsPub(pub, oldFP) {
		if ok, err := exists(f.rec.archived(pub)); err != nil || !ok {
			return fmt.Errorf("the old public key is not archived; %s was not removed (%v)", pub, err)
		}
		if err := removeIfExists(pub); err != nil {
			return err
		}
	}
	syncDir(filepath.Dir(f.old()))
	return nil
}

// planConfig plans the ssh_config edits for the move from the old to the
// live path. When the new key took the default name, hosts that relied on
// the default identities find it on their own, so only hosts that name the
// old key explicitly count as rotated.
func (f *finalizer) planConfig() ([]sshconfig.Edit, error) {
	cfg, err := sshconfig.Load(f.e.SSHConfigPath)
	if err != nil {
		return nil, err
	}
	defaultName := filepath.Base(f.live()) == "id_"+string(f.job.NewType)
	var rotated []string
	for _, h := range f.job.Hosts {
		alias, ok := strings.CutPrefix(h.HostID, "config:")
		if !ok || h.State != HostDone {
			continue // manual hosts are not in ssh_config
		}
		if defaultName && !cfg.NamesIdentityFile(alias, f.old()) {
			continue
		}
		rotated = append(rotated, alias)
	}
	return cfg.PlanIdentityEdits(f.old(), f.live(), rotated)
}

// configTimestamp is the timestamp of the config backups: that of the
// archive directory.
func (f *finalizer) configTimestamp() string {
	ts := filepath.Base(f.rec.ArchiveDir)
	if len(ts) > len("20060102T150405Z") {
		ts = ts[:len("20060102T150405Z")]
	}
	return ts
}

// editConfig makes ssh_config find the key at its new path. It runs once:
// its outcome is recorded, and a failure is recorded and reported but does
// not stop the finalisation.
func (f *finalizer) editConfig(context.Context) error {
	rec := f.rec
	switch rec.ConfigStatus {
	case ConfigUnchanged, ConfigApplied, ConfigManual, ConfigFailed:
		return nil
	}
	if f.live() == f.old() || f.e.SSHConfigPath == "" {
		rec.ConfigStatus = ConfigUnchanged
		return f.r.save()
	}

	edits, err := f.planConfig()
	switch {
	case errors.Is(err, sshconfig.ErrHasMatch):
		rec.ConfigStatus, rec.ManualInstructions = ConfigManual, sshconfig.ManualInstructions(edits)
		return f.r.save()
	case err != nil:
		return f.configFailed(err, nil)
	}

	if rec.ConfigStatus == ConfigApplying {
		// An earlier run stopped around ApplyEdits. Planning again on
		// the applied config yields nothing; on the untouched config,
		// the same edits.
		switch {
		case len(edits) == 0:
			rec.ConfigStatus, rec.ConfigBackups = ConfigApplied, f.existingBackups(rec.ConfigEdits)
			return f.r.save()
		case !slices.Equal(edits, rec.ConfigEdits):
			rec.ConfigEdits = nil
			return f.configFailed(errors.New("an earlier attempt to edit ssh_config was interrupted; check it and make the edits by hand"), edits)
		}
	}
	if len(edits) == 0 {
		rec.ConfigStatus = ConfigUnchanged
		return f.r.save()
	}

	// Record the edits before making them.
	rec.ConfigStatus, rec.ConfigEdits = ConfigApplying, edits
	if err := f.r.save(); err != nil {
		return err
	}
	backups, err := sshconfig.ApplyEdits(edits, f.configTimestamp())
	var partial *sshconfig.PartialApplyError
	switch {
	case errors.As(err, &partial):
		// Some files still hold the edits: keep only those, so a revert
		// removes them, and give instructions for the rest.
		var kept, rest []sshconfig.Edit
		for _, e := range edits {
			if _, ok := partial.Unrestored[e.File]; ok {
				kept = append(kept, e)
			} else {
				rest = append(rest, e)
			}
		}
		rec.ConfigEdits, rec.ConfigUnrestored = kept, partial.Unrestored
		rec.ConfigBackups = map[string]string{}
		for file, b := range partial.Unrestored {
			if b != "" {
				rec.ConfigBackups[file] = b
			}
		}
		return f.configFailed(err, rest)
	case err != nil:
		rec.ConfigEdits = nil
		return f.configFailed(err, edits)
	}
	rec.ConfigStatus, rec.ConfigBackups = ConfigApplied, backups
	return f.r.save()
}

// configFailed records a failed config step; manual are the edits left for
// the user to make.
func (f *finalizer) configFailed(err error, manual []sshconfig.Edit) error {
	f.rec.ConfigStatus, f.rec.ConfigError = ConfigFailed, err.Error()
	if len(manual) > 0 {
		f.rec.ManualInstructions = sshconfig.ManualInstructions(manual)
	}
	f.warn = fmt.Errorf("the new key is in place, but ssh_config could not be updated: %w", err)
	return f.r.save()
}

// existingBackups finds the backups ApplyEdits made of the edited files.
func (f *finalizer) existingBackups(edits []sshconfig.Edit) map[string]string {
	out := map[string]string{}
	for _, e := range edits {
		b := e.File + ".rossh-" + f.configTimestamp()
		if ok, err := exists(b); err == nil && ok {
			out[e.File] = b
		}
	}
	return out
}

func (f *finalizer) updateManual(context.Context) error {
	if f.e.Manual == nil || f.live() == f.old() {
		return nil
	}
	return f.e.Manual.ReplaceIdentity(f.old(), f.live())
}

// updateAgent swaps the old key for the new one in ssh-agent if the old key
// is loaded there. Problems are recorded, not returned: the key files are
// already in place.
func (f *finalizer) updateAgent(ctx context.Context) error {
	if f.e.Agent == nil || f.rec.AgentUpdated {
		return nil
	}
	err := swapAgentKey(ctx, f.e, f.job.OldKey.Fingerprint, f.job.NewFingerprint, f.live(), newKeyComment(f.job), func() {
		f.rec.AgentUpdated = true
	})
	if err != nil {
		f.rec.AgentError = err.Error()
	}
	return f.r.save()
}

// swapAgentKey replaces the key out with the key in (loaded from inPath)
// in ssh-agent when out is loaded there. in is added before out is removed,
// so the agent always holds one of them. added is called once in is in the
// agent. An agent that cannot be reached is not an error.
func swapAgentKey(ctx context.Context, e *Engine, out, in, inPath, comment string, added func()) error {
	ag, closer, err := e.Agent()
	if errors.Is(err, sshclient.ErrNoAgent) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ssh-agent: %w", err)
	}
	defer closer.Close()
	list, err := ag.List()
	if err != nil {
		return fmt.Errorf("list ssh-agent keys: %w", err)
	}
	var outKey *agent.Key
	inLoaded := false
	for _, k := range list {
		switch ssh.FingerprintSHA256(k) {
		case out:
			outKey = k
		case in:
			inLoaded = true
		}
	}
	if outKey == nil {
		if inLoaded {
			added() // swapped by an earlier, interrupted run
		}
		return nil
	}
	if !inLoaded {
		raw, err := e.Keyring.PrivateKey(ctx, inPath)
		if err != nil {
			return fmt.Errorf("load %s for ssh-agent: %w", inPath, err)
		}
		err = ag.Add(agent.AddedKey{PrivateKey: raw, Comment: comment})
		zeroKey(raw)
		if err != nil {
			return fmt.Errorf("add %s to ssh-agent: %w", inPath, err)
		}
	}
	added()
	if err := ag.Remove(outKey); err != nil {
		return fmt.Errorf("remove the replaced key from ssh-agent: %w", err)
	}
	return nil
}

// newKeyComment is the comment of the new key, for ssh-agent.
func newKeyComment(job *Job) string {
	if _, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(job.NewAuthorizedLine)); err == nil {
		return comment
	}
	return ""
}

// pubComment is the comment in the public key file at p, or "".
func pubComment(p string) string {
	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	if _, comment, _, _, err := ssh.ParseAuthorizedKey(data); err == nil {
		return comment
	}
	return ""
}

// zeroKey clears key material where its representation allows it.
func zeroKey(raw any) {
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		clear(*k)
	case ed25519.PrivateKey:
		clear(k)
	}
}

// updateKeyring points the keyring at the keys' new homes: the live path
// now holds the new key, and the archive the old one, for later rollbacks.
func (f *finalizer) updateKeyring() {
	kr := f.e.Keyring
	archived := f.rec.archived(f.old())
	oldS := quietSigner(kr, f.job.OldKey.Fingerprint, f.old(), archived)
	newS := quietSigner(kr, f.job.NewFingerprint, f.job.StagedPath, f.live())
	for _, p := range []string{f.job.StagedPath, f.old(), f.live(), archived} {
		kr.Forget(p)
	}
	if oldS != nil {
		kr.Put(archived, oldS)
	}
	if newS != nil {
		kr.Put(f.live(), newS)
	}
}

// quietSigner returns the signer for the key with fingerprint fp that the
// keyring holds for one of paths, or that loads from one of them without a
// passphrase. It never asks for a passphrase and returns nil if none fits.
func quietSigner(kr *keys.Keyring, fp string, paths ...string) ssh.Signer {
	for _, p := range paths {
		if p == "" {
			continue
		}
		s, err := kr.Signer(quiet(), p)
		if err != nil || ssh.FingerprintSHA256(s.PublicKey()) != fp {
			s, err = keys.LoadSigner(p, nil)
		}
		if err == nil && ssh.FingerprintSHA256(s.PublicKey()) == fp {
			return s
		}
	}
	return nil
}

// DeleteArchivedKey deletes the archived old key pair of a finalised job:
// each file is overwritten with random bytes, synced and removed (see
// overwrite for what this cannot guarantee on SSDs and copy-on-write file
// systems). The record is marked first, so a half-destroyed key is never
// offered for a rollback or revert; calling it again finishes an
// interrupted deletion.
//
// It is refused unless every host is known to accept the new key (see
// hostsNeedingOldKey), since deleting the archive could otherwise lock the
// user out of a host.
func (e *Engine) DeleteArchivedKey(jobID string) error {
	if err := e.checkLocal(); err != nil {
		return err
	}
	if err := e.acquire(jobID); err != nil {
		return err
	}
	defer e.release(jobID)
	job, err := e.Store.Load(jobID)
	if err != nil {
		return err
	}
	if err := job.checkKind(); err != nil {
		return err
	}
	if !job.IsRotate() {
		return fmt.Errorf("%w: job %s is a %s job and has no archived key", ErrNotApplicable, job.ID, job.Kind)
	}
	rec := job.Finalize
	if job.State != JobFinalized || rec == nil || (rec.ArchiveDir == "" && rec.DeletedArchiveDir == "") {
		return errors.New("this job has no archived key to delete")
	}
	dir := rec.ArchiveDir
	if dir == "" {
		dir = rec.DeletedArchiveDir
		if ok, err := exists(dir); err != nil || !ok {
			if err == nil {
				err = errors.New("the archived key was already deleted")
			}
			return err
		}
	} else {
		if names := hostsNeedingOldKey(job); len(names) > 0 {
			return fmt.Errorf("these hosts may still accept only the old key, so deleting it would lock you out of them: %s. Retry or roll them back first, or delete %s by hand if they no longer matter", strings.Join(names, ", "), dir)
		}
		if names := accountsNeedingOldKey(job); len(names) > 0 {
			return fmt.Errorf("these accounts may still hold only the old key, so deleting it would cut you off from them: %s. Retry or roll them back first, or delete %s by hand if they no longer matter", strings.Join(names, ", "), dir)
		}
		rec.DeletedArchiveDir, rec.ArchiveDir = dir, ""
		r := &run{e: e, job: job}
		if err := r.save(); err != nil {
			return err
		}
	}
	e.Keyring.Forget(filepath.Join(dir, filepath.Base(job.OldKey.PrivatePath)))
	return e.destroyDir(dir)
}

// hostsNeedingOldKey lists the hosts of a finalised job that are not known
// to accept the new key, so the old key may be the only one they accept.
// Only two records prove the new key: a host whose rotation finished
// cleanly (done, no error) and a host rolled back with the new key kept
// (which RollbackHost sets only for a proven key). Everything else blocks:
// verified, partial or new_added hosts with or without an error (their
// final verification may have failed), failed and pending hosts, and
// unsupported hosts for any reason, including a missing old key, since a
// custom AuthorizedKeysFile may still hold the old key.
func hostsNeedingOldKey(job *Job) []string {
	var out []string
	for _, h := range job.Hosts {
		switch {
		case h.State == HostDone && h.Error == "":
		case h.State == HostRolledBack && h.KeptNewKey:
		default:
			out = append(out, h.Alias)
		}
	}
	return out
}

// destroyDir overwrites and removes every regular file under dir, removes
// anything else without following it, then removes the directories.
func (e *Engine) destroyDir(dir string) error {
	var files, dirs []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			dirs = append(dirs, p)
		default:
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range files {
		fi, err := os.Lstat(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if fi.Mode().IsRegular() {
			if err := overwrite(p); err != nil {
				errs = append(errs, fmt.Errorf("overwrite %s: %w", p, err))
				continue
			}
			if err := e.step("overwritten:" + p); err != nil {
				return err
			}
		}
		if err := removeIfExists(p); err != nil {
			errs = append(errs, err)
		}
	}
	slices.Reverse(dirs) // children before parents
	for _, d := range dirs {
		if err := removeIfExists(d); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
