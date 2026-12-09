package rotation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// RollbackHost puts the old key back on one host (design §5.5). The old
// lines are re-inserted at their original position if they are missing,
// and every other line is left as it is.
//
// Before finalisation the new key is removed too, but only after a fresh
// connection has proven that the old key logs in on its own: the host ends
// up as it was. After finalisation the new key is kept, so the host trusts
// both keys, but only if it is proven to work there (verified during the
// rotation, or a fresh login with it succeeds); KeptNewKey records that. A
// new line that is not proven is removed like before finalisation, so the
// record never claims the host trusts a key it may not accept.
func (e *Engine) RollbackHost(ctx context.Context, jobID, hostID string) error {
	if err := e.check(); err != nil {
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
	switch {
	case job.IsRemove():
		return e.rollbackRemove(ctx, job, hostID)
	case job.IsGrant():
		return e.rollbackGrant(ctx, job, hostID)
	}
	switch {
	case job.State == JobFinalized && job.Finalize != nil && job.Finalize.ArchiveDir == "":
		return errors.New("the archived old key was deleted, so hosts can no longer be rolled back")
	case job.State == JobFinalized:
	case job.State == JobRunning || job.State == JobAwaitingFinalize:
		if job.Finalize != nil {
			return fmt.Errorf("finalisation of job %s has started; finish it or revert the job", job.ID)
		}
	default:
		return fmt.Errorf("job %s is %s; its hosts cannot be rolled back", job.ID, job.State)
	}
	i := job.hostIndex(hostID)
	if i < 0 {
		return fmt.Errorf("host %q is not part of job %s", hostID, job.ID)
	}
	switch h := job.Hosts[i]; {
	case h.State == HostUnsupported:
		return fmt.Errorf("%s was never modified, so there is nothing to roll back", h.Alias)
	case h.State == HostRolledBack:
		return fmt.Errorf("%s is already rolled back", h.Alias)
	case h.NewLine == "":
		return fmt.Errorf("the new key was never added to %s, so there is nothing to roll back", h.Alias)
	}

	oldSigner, err := e.oldSigner(ctx, job)
	if err != nil {
		return err
	}
	r := &run{e: e, job: job}
	return e.rollbackHost(ctx, r, e.jobConnector(job, oldSigner), i, oldSigner, job.State == JobFinalized)
}

// oldSigner loads the old key from the archive or its own path, asking for
// its passphrase if needed.
func (e *Engine) oldSigner(ctx context.Context, job *Job) (ssh.Signer, error) {
	var paths []string
	if rec := job.Finalize; rec != nil && rec.ArchiveDir != "" {
		paths = append(paths, rec.archived(job.OldKey.PrivatePath))
	}
	paths = append(paths, job.OldKey.PrivatePath)
	return e.findSigner(ctx, job.OldKey.Fingerprint, paths...)
}

// findSigner returns the signer of the first of paths that holds the key
// with fingerprint fp. A stale keyring entry for a path whose file changed
// is dropped.
func (e *Engine) findSigner(ctx context.Context, fp string, paths ...string) (ssh.Signer, error) {
	var errs []error
	for _, p := range paths {
		got, err := e.keyFingerprint(ctx, p)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		if got != fp {
			continue
		}
		s, err := e.Keyring.Signer(ctx, p)
		if err == nil && ssh.FingerprintSHA256(s.PublicKey()) != fp {
			e.Keyring.Forget(p)
			s, err = e.Keyring.Signer(ctx, p)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if ssh.FingerprintSHA256(s.PublicKey()) == fp {
			return s, nil
		}
	}
	return nil, errors.Join(append([]error{fmt.Errorf("the key %s was not found in %v", fp, paths)}, errs...)...)
}

// jobConnector returns the connector with the job's keys offered after the
// agent and identity files: the old key and, if it loads without a prompt,
// the new one, wherever they are.
func (e *Engine) jobConnector(job *Job, oldSigner ssh.Signer) Connector {
	var signers []ssh.Signer
	if oldSigner != nil {
		signers = append(signers, oldSigner)
	}
	paths := []string{job.StagedPath}
	if job.Finalize != nil {
		paths = append(paths, job.Finalize.LivePrivatePath)
	}
	if s := quietSigner(e.Keyring, job.NewFingerprint, paths...); s != nil {
		signers = append(signers, s)
	}
	if x, ok := e.Connector.(extraSignerConnector); ok && len(signers) > 0 {
		return x.withExtra(signers)
	}
	return e.Connector
}

// rollbackHost rolls back host i: re-insert the old lines if missing, prove
// the old key logs in with a fresh connection, then (unless keepNew) remove
// the new key. Failures are recorded on the host and returned; the host is
// never left without a working key.
func (e *Engine) rollbackHost(ctx context.Context, r *run, conn Connector, i int, oldSigner ssh.Signer, keepNew bool) error {
	h := r.host(i)
	oldFP, newFP := r.job.OldKey.Fingerprint, r.job.NewFingerprint
	fail := func(err error) error {
		err = fmt.Errorf("roll back %s: %w", h.Alias, err)
		r.update(i, func(hj *HostJob) { hj.Error = err.Error() })
		return err
	}
	if len(h.OldLines) == 0 {
		return fail(errors.New("the job has no record of the old key's lines"))
	}
	unlock, err := e.lockHost(ctx, h)
	if err != nil {
		return fmt.Errorf("roll back %s: %w", h.Alias, err)
	}
	defer unlock()
	edit, err := conn.Connect(ctx, h.HostID, sshclient.AuthMode{})
	if err != nil {
		return fail(err)
	}
	defer edit.Close()
	ed := &editor{e: e, ctx: ctx, sess: edit}
	read, write := ed.read, ed.write

	f, info, err := read()
	if err != nil {
		return fail(err)
	}
	if len(f.IndexOf(oldFP)) == 0 {
		f.Reinsert(h.OldLines, h.OldLineIndex)
		if err := write(f, info, func(g *authkeys.File) bool { return len(g.IndexOf(oldFP)) > 0 }); err != nil {
			return fail(fmt.Errorf("put the old key back: %w", err))
		}
	}

	// The old key must log in on its own before the new key goes.
	if err := e.verifyKey(ctx, conn, h.HostID, oldSigner); err != nil {
		return fail(fmt.Errorf("the old key is in authorized_keys but does not log in (%v); the new key was kept", err))
	}

	f, info, err = read()
	if err != nil {
		return fail(fmt.Errorf("the old key works, but the new key was not checked: %w", err))
	}
	if len(f.IndexOf(oldFP)) == 0 {
		return fail(errors.New("the old key disappeared from authorized_keys, so the new key was kept"))
	}
	kept := false
	if len(f.IndexOf(newFP)) > 0 {
		if keepNew {
			if kept, err = e.newKeyProven(ctx, conn, r.job, h); err != nil {
				return fail(fmt.Errorf("the old key works, but whether the new key does is unknown: %w", err))
			}
		}
		if !kept {
			f.RemoveFingerprint(newFP)
			if err := write(f, info, func(g *authkeys.File) bool { return len(g.IndexOf(newFP)) == 0 }); err != nil {
				return fail(fmt.Errorf("the old key works, but the new key was not removed: %w", err))
			}
		}
	}
	return r.update(i, func(hj *HostJob) {
		hj.State, hj.Error, hj.KeptNewKey = HostRolledBack, "", kept
	})
}

// editor reads and writes authorized_keys through one session for a
// rollback.
type editor struct {
	e    *Engine
	ctx  context.Context
	sess Session
}

func (ed *editor) op() (context.Context, context.CancelFunc) {
	return context.WithTimeout(ed.ctx, ed.e.hostTimeout())
}

// read returns the parsed file; a symlink or a missing file is an error,
// since neither shows what the host trusts.
func (ed *editor) read() (*authkeys.File, remote.FileInfo, error) {
	c, cancel := ed.op()
	defer cancel()
	data, info, err := ed.sess.ReadAuthorizedKeys(c)
	if err == nil && !conclusive(info, nil) {
		err = errors.New(inconclusive(info, nil))
	}
	if err != nil {
		return nil, info, err
	}
	return authkeys.Parse(data), info, nil
}

// write replaces the file with f and returns nil only if the write is known
// to have landed: it succeeded, a timed-out write was learned (through its
// PendingWriteError) to have landed, or a failed write is found to have
// landed by landed on a re-read.
func (ed *editor) write(f *authkeys.File, info remote.FileInfo, landed func(*authkeys.File) bool) error {
	c, cancel := ed.op()
	err := ed.sess.WriteAuthorizedKeys(c, f.Bytes(), info.Mode)
	inFlight := err != nil && c.Err() != nil
	cancel()
	switch {
	case err == nil:
		return nil
	case inFlight:
		// Learn what became of it before acting on the file again.
		var pe *remote.PendingWriteError
		if errors.As(err, &pe) {
			wc, wcancel := context.WithTimeout(context.WithoutCancel(ed.ctx), recoveryFactor*ed.e.hostTimeout())
			replaced, known := pe.Wait(wc)
			wcancel()
			if known && replaced {
				return nil
			}
			if known {
				return err
			}
		}
		return fmt.Errorf("%w; the write did not finish in time, so whether authorized_keys changed is unknown", err)
	}
	if again, _, rerr := ed.read(); rerr == nil && landed(again) {
		return nil
	}
	return err
}

// newKeyProven reports whether the new key, present in host h's file, is
// known to log in: the host's rotation finished cleanly (done, no error),
// or a fresh login with the new key alone succeeds now. Any other record,
// including verified or partial ones and done hosts with an error, may
// hide a failed final verification, so it is checked by logging in.
func (e *Engine) newKeyProven(ctx context.Context, conn Connector, job *Job, h HostJob) (bool, error) {
	if h.State == HostDone && h.Error == "" {
		return true, nil
	}
	paths := []string{job.StagedPath}
	if job.Finalize != nil {
		paths = append([]string{job.Finalize.LivePrivatePath}, paths...)
	}
	s, err := e.findSigner(ctx, job.NewFingerprint, paths...)
	if err != nil {
		return false, err
	}
	return e.verifyKey(ctx, conn, h.HostID, s) == nil, nil
}

// verifyKey logs in on a brand-new connection with signer only and makes a
// round trip.
func (e *Engine) verifyKey(ctx context.Context, conn Connector, hostID string, signer ssh.Signer) error {
	v, err := conn.Connect(ctx, hostID, sshclient.AuthMode{Only: signer})
	if err != nil {
		return err
	}
	defer v.Close()
	want := ssh.FingerprintSHA256(signer.PublicKey())
	if got := v.AuthedWith(); got != want {
		return fmt.Errorf("the login was authenticated by %q, not by %s", got, want)
	}
	c, cancel := context.WithTimeout(ctx, e.hostTimeout())
	defer cancel()
	return v.Ping(c)
}

// needsRevert reports whether a host may hold the new key.
func needsRevert(h HostJob) bool {
	switch {
	case h.State == HostUnsupported, h.NewLine == "":
		return false
	case h.State == HostRolledBack:
		return h.KeptNewKey
	}
	return true
}

// RevertJob undoes a whole job (design §5.5). Every host that may hold the
// new key gets the pre-finalisation rollback, and so does every account
// target that may hold it or miss the old key (the old key is added again
// and the new key removed; see AccountStep.Rollback). Only when all of them
// succeeded is the local side undone: the ssh_config edits are reverted
// (once), the archived key moves back to its path, the new key moves to
// <archive>/reverted-new/, ssh-agent gets the old key back and manual hosts
// follow it. A job that was never finalised only has its staged key moved
// there, so the key can be rotated again.
//
// Every local step checks what is on disk, so calling RevertJob again after
// an interruption finishes it, including after an interrupted Finalize.
//
// A remove job has nothing local: every host it removed lines from gets them
// back (see RollbackHost), and SSHDir is not needed.
func (e *Engine) RevertJob(ctx context.Context, jobID string) error {
	if err := e.check(); err != nil {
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
	switch {
	case job.IsRemove():
		return e.revertRemove(ctx, job)
	case job.IsGrant():
		return e.revertGrant(ctx, job)
	}
	if err := e.checkLocal(); err != nil {
		return err
	}
	rec := job.Finalize
	switch {
	case job.State != JobRunning && job.State != JobAwaitingFinalize && job.State != JobFinalized:
		return fmt.Errorf("job %s is %s and cannot be reverted", job.ID, job.State)
	case rec != nil && rec.ArchiveDir == "":
		return errors.New("the archived old key was deleted, so the job can no longer be reverted")
	case job.State == JobFinalized:
		if err := e.checkNoJobUses(job); err != nil {
			return err
		}
	}
	r := &run{e: e, job: job}

	var idx []int
	for i, h := range job.Hosts {
		if needsRevert(h) {
			idx = append(idx, i)
		}
	}
	if len(idx) > 0 {
		oldSigner, err := e.oldSigner(ctx, job)
		if err != nil {
			return err
		}
		conn := e.jobConnector(job, oldSigner)
		var mu sync.Mutex
		var errs []error
		e.forEach(ctx, idx, func(i int) {
			if err := e.rollbackHost(ctx, r, conn, i, oldSigner, false); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		})
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(errs) > 0 {
			return fmt.Errorf("the job was not reverted, because some hosts could not be rolled back; retry when they are reachable: %w", errors.Join(errs...))
		}
	}
	if err := e.step("hosts"); err != nil {
		return err
	}
	var accIdx []int
	for i, a := range job.Accounts {
		if a.NeedsRevert() {
			accIdx = append(accIdx, i)
		}
	}
	if len(accIdx) > 0 {
		var mu sync.Mutex
		var errs []error
		e.forEach(ctx, accIdx, func(i int) {
			if err := e.rollbackAccount(ctx, r, i, false); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		})
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(errs) > 0 {
			return fmt.Errorf("the job was not reverted, because some accounts could not be rolled back; retry when they can be reached: %w", errors.Join(errs...))
		}
	}
	if err := e.step("accounts"); err != nil {
		return err
	}

	v := &reverter{e: e, r: r, job: job, rec: rec}
	return v.finish(ctx)
}

// checkNoJobUses refuses to revert job while a newer unfinished job rotates
// the key that job installed.
func (e *Engine) checkNoJobUses(job *Job) error {
	jobs, err := e.Store.List()
	if err != nil {
		return err
	}
	live := job.Finalize.LivePrivatePath
	for _, o := range jobs {
		if o.ID != job.ID && (o.State == JobRunning || o.State == JobAwaitingFinalize) && o.OldKey.PrivatePath == live {
			return fmt.Errorf("job %s is rotating %s; finish or revert it first", o.ID, live)
		}
	}
	return nil
}

// forEach runs f for idx with a bounded worker pool.
func (e *Engine) forEach(ctx context.Context, idx []int, f func(i int)) {
	workers := e.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, i := range idx {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			f(i)
		})
	}
	wg.Wait()
}

// reverter runs the local steps of one RevertJob call. rec is nil for a job
// that was never finalised.
type reverter struct {
	e   *Engine
	r   *run
	job *Job
	rec *FinalizeRecord
}

func (v *reverter) old() string { return v.job.OldKey.PrivatePath }

// newName is the name of the new key: its live path, or its staged path
// before finalisation.
func (v *reverter) newName() string {
	if v.rec != nil {
		return v.rec.LivePrivatePath
	}
	return v.job.StagedPath
}

func (v *reverter) finish(ctx context.Context) error {
	steps := []struct {
		name string
		do   func(context.Context) error
	}{
		{"config-reverted", v.revertConfig},
		{"stashed-new", v.stashNew},
		{"restored-old", v.restoreOld},
		{"removed-new", v.removeNew},
		{"agent", v.restoreAgent},
		{"manual", v.restoreManual},
	}
	var warn error
	for _, s := range steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.do(ctx); err != nil {
			var w warning
			if !errors.As(err, &w) {
				return err
			}
			warn = errors.Join(warn, w.err)
		}
		if err := v.e.step(s.name); err != nil {
			return err
		}
	}
	kr := v.e.Keyring
	oldS := quietSigner(kr, v.job.OldKey.Fingerprint, v.old())
	paths := []string{v.job.StagedPath, v.old()}
	if v.rec != nil {
		paths = append(paths, v.rec.LivePrivatePath, v.rec.archived(v.old()))
	}
	for _, p := range paths {
		kr.Forget(p)
	}
	if oldS != nil {
		kr.Put(v.old(), oldS)
	}
	v.job.State = JobReverted
	if err := v.r.save(); err != nil {
		return err
	}
	return warn
}

// warning is a problem that is recorded and reported but does not stop the
// revert.
type warning struct{ err error }

func (w warning) Error() string { return w.err.Error() }

// revertConfig undoes the ssh_config edits, at most once.
func (v *reverter) revertConfig(context.Context) error {
	rec := v.rec
	if rec == nil || rec.ConfigReverted || len(rec.ConfigEdits) == 0 {
		return nil
	}
	if rec.ConfigStatus == ConfigApplying {
		// Finalize stopped around ApplyEdits: the edits are in place only
		// if planning again finds nothing left to do.
		f := &finalizer{e: v.e, r: v.r, job: v.job, rec: rec}
		edits, err := f.planConfig()
		if err != nil && !errors.Is(err, sshconfig.ErrHasMatch) {
			return err
		}
		if len(edits) > 0 {
			rec.ConfigEdits = nil // never applied
			return v.r.save()
		}
	}
	rec.ConfigReverted = true
	if err := v.r.save(); err != nil {
		return err
	}
	if err := sshconfig.RevertEdits(rec.ConfigEdits); err != nil {
		rec.ConfigRevertError = err.Error()
		if serr := v.r.save(); serr != nil {
			return serr
		}
		return warning{fmt.Errorf("ssh_config could not be reverted (restore it from %v): %w", rec.ConfigBackups, err)}
	}
	return nil
}

// revertedDir returns (and records) where the new key goes.
func (v *reverter) revertedDir() (string, error) {
	if v.job.RevertedKeyDir != "" {
		return v.job.RevertedKeyDir, nil
	}
	var base string
	if v.rec != nil {
		base = v.rec.ArchiveDir
	} else {
		var err error
		base, err = freeName(filepath.Join(v.e.SSHDir, archiveDirName, appdata.Timestamp(v.e.now())), "-%d")
		if err != nil {
			return "", err
		}
	}
	v.job.RevertedKeyDir = filepath.Join(base, revertedDirName)
	return v.job.RevertedKeyDir, v.r.save()
}

// stashNew copies the new key pair into the reverted-new directory.
func (v *reverter) stashNew(context.Context) error {
	dir, err := v.revertedDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(v.e.SSHDir, 0o700); err != nil {
		return err
	}
	for _, d := range []string{filepath.Join(v.e.SSHDir, archiveDirName), filepath.Dir(dir), dir} {
		if err := mkdirPrivate(d); err != nil {
			return err
		}
	}
	newFP := v.job.NewFingerprint
	dst := filepath.Join(dir, filepath.Base(v.newName()))
	srcs := []string{v.job.StagedPath}
	if v.rec != nil {
		srcs = append([]string{v.rec.LivePrivatePath}, srcs...)
	}
	if ok, err := exists(dst); err != nil {
		return err
	} else if !ok {
		src := ""
		for _, p := range srcs {
			if holds(p, newFP) {
				src = p
				break
			}
		}
		if src == "" {
			return fmt.Errorf("the new key is in none of %v", srcs)
		}
		if err := copyFile(src, dst); err != nil {
			return err
		}
	}
	if ok, err := exists(dst + ".pub"); err != nil || ok {
		return err
	}
	for _, p := range srcs {
		if holdsPub(p+".pub", newFP) {
			return copyFile(p+".pub", dst+".pub")
		}
	}
	return nil
}

// stashed reports whether the reverted-new directory holds the new key.
func (v *reverter) stashed() bool {
	return v.job.RevertedKeyDir != "" && holds(filepath.Join(v.job.RevertedKeyDir, filepath.Base(v.newName())), v.job.NewFingerprint)
}

// restoreOld moves the archived old key pair back to its path. The new key
// at that path (same name) is replaced only once it is stashed.
func (v *reverter) restoreOld(context.Context) error {
	if v.rec == nil {
		return nil
	}
	oldFP, newFP := v.job.OldKey.Fingerprint, v.job.NewFingerprint
	move := func(path, archived string, isOld, isNew func(string) bool) error {
		if isOld(path) {
			// Back already, or never moved (an interrupted Finalize).
			if isOld(archived) {
				return removeIfExists(archived)
			}
			return nil
		}
		if ok, err := exists(archived); err != nil || !ok {
			return fmt.Errorf("the archived old key %s is missing (%v)", archived, err)
		}
		if !isOld(archived) {
			return fmt.Errorf("%s is not the old key", archived)
		}
		if taken, err := exists(path); err != nil {
			return err
		} else if taken && !(isNew(path) && v.stashed()) {
			return fmt.Errorf("%s holds another key; rossh does not overwrite it", path)
		}
		return rename(archived, path)
	}
	isOld := func(p string) bool { return holds(p, oldFP) }
	isNew := func(p string) bool { return holds(p, newFP) }
	if err := move(v.old(), v.rec.archived(v.old()), isOld, isNew); err != nil {
		return err
	}
	pub := v.job.OldKey.PublicPath
	if pub == "" {
		return nil
	}
	archivedPub := v.rec.archived(pub)
	if ok, err := exists(archivedPub); err != nil || (!ok && !holdsPub(pub, oldFP)) {
		return err // no archived .pub to restore
	}
	return move(pub, archivedPub,
		func(p string) bool { return holdsPub(p, oldFP) },
		func(p string) bool { return holdsPub(p, newFP) })
}

// removeNew removes the new key pair from the live and staged paths once it
// is stashed.
func (v *reverter) removeNew(context.Context) error {
	newFP := v.job.NewFingerprint
	paths := []string{v.job.StagedPath}
	if v.rec != nil && v.rec.LivePrivatePath != v.old() {
		paths = append(paths, v.rec.LivePrivatePath)
	}
	for _, p := range paths {
		if holds(p, newFP) {
			if !v.stashed() {
				return fmt.Errorf("the new key is not stashed; %s was not removed", p)
			}
			if err := removeIfExists(p); err != nil {
				return err
			}
		}
		if holdsPub(p+".pub", newFP) {
			if err := removeIfExists(p + ".pub"); err != nil {
				return err
			}
		}
		syncDir(filepath.Dir(p))
	}
	return nil
}

// restoreAgent swaps the new key for the old one in ssh-agent if
// finalisation swapped them.
func (v *reverter) restoreAgent(ctx context.Context) error {
	if v.rec == nil || !v.rec.AgentUpdated || v.e.Agent == nil {
		return nil
	}
	err := swapAgentKey(ctx, v.e, v.job.NewFingerprint, v.job.OldKey.Fingerprint, v.old(), pubComment(v.job.OldKey.PublicPath), func() {})
	if err != nil {
		return warning{fmt.Errorf("ssh-agent was not restored: %w", err)}
	}
	return nil
}

func (v *reverter) restoreManual(context.Context) error {
	if v.rec == nil || v.e.Manual == nil || v.rec.LivePrivatePath == v.old() {
		return nil
	}
	return v.e.Manual.ReplaceIdentity(v.rec.LivePrivatePath, v.old())
}

// CleanupBackups removes the remote authorized_keys backups of a job, one
// per host. A backup that is already gone counts as removed. Hosts that
// cannot be reached keep their BackupPath and are reported.
func (e *Engine) CleanupBackups(ctx context.Context, jobID string) error {
	if err := e.check(); err != nil {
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
	if job.State == JobRunning {
		return fmt.Errorf("job %s is still running; resume or revert it first", job.ID)
	}
	var idx []int
	for i, h := range job.Hosts {
		if h.BackupPath != "" {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return nil
	}
	conn := e.Connector // a remove or grant job has no keys of its own to offer
	if job.IsRotate() {
		var oldPaths []string
		if job.Finalize != nil && job.Finalize.ArchiveDir != "" {
			oldPaths = append(oldPaths, job.Finalize.archived(job.OldKey.PrivatePath))
		}
		oldPaths = append(oldPaths, job.OldKey.PrivatePath)
		conn = e.jobConnector(job, quietSigner(e.Keyring, job.OldKey.Fingerprint, oldPaths...))
	}
	r := &run{e: e, job: job}

	var mu sync.Mutex
	var errs []error
	e.forEach(ctx, idx, func(i int) {
		h := r.host(i)
		err := func() error {
			unlock, err := e.lockHost(ctx, h)
			if err != nil {
				return err
			}
			defer unlock()
			sess, err := conn.Connect(ctx, h.HostID, sshclient.AuthMode{})
			if err != nil {
				return err
			}
			defer sess.Close()
			c, cancel := context.WithTimeout(ctx, e.hostTimeout())
			defer cancel()
			if err := sess.Remove(c, h.BackupPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			return r.update(i, func(hj *HostJob) { hj.BackupPath = "" })
		}()
		if err != nil {
			mu.Lock()
			errs = append(errs, fmt.Errorf("%s: %w", h.Alias, err))
			mu.Unlock()
		}
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.Join(errs...)
}
