package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/sshclient"
)

// ErrNotApplicable is returned by operations that do not apply to a job's
// kind, such as finalising a remove job.
var ErrNotApplicable = errors.New("not applicable to this kind of job")

// RemoveRequest asks for a new remove job.
type RemoveRequest struct {
	// Fingerprint is the SHA256 fingerprint of the key to remove.
	Fingerprint string `json:"fingerprint"`
	// HostIDs are inventory host IDs. "Revoke everywhere" is a request
	// with every host whose file holds the key.
	HostIDs []string `json:"hostIds"`
	// Reason and ReasonNote are kept in the job only, as for rotations
	// (see NormalizeReason).
	Reason     string `json:"reason"`
	ReasonNote string `json:"reasonNote"`
}

// checkKind refuses a job of a kind this version does not know.
func (j *Job) checkKind() error {
	switch j.Kind {
	case JobKindRotate, JobKindRemove, JobKindGrant, "":
		return nil
	}
	return fmt.Errorf("job %s is of kind %q, which this version of rossh does not know; update rossh to work on it", j.ID, j.Kind)
}

// StartRemove persists a new remove job and only then removes the key with
// fingerprint req.Fingerprint from the selected hosts (design §3.1). Local
// keys, ssh_config and ssh-agent are never touched. It returns the job as
// it stands when every host has run, in JobCompleted; host failures and
// refusals are recorded in the job, not returned. If ctx is cancelled,
// hosts that were not finished keep their state for Resume, the job stays
// JobRunning and ctx's error is returned with it.
//
// Per host, the key is removed only if the lockout guards pass (see
// removeGuards), after a backup, and only stays removed once a brand-new
// connection with the key the editing session logged in with succeeds.
func (e *Engine) StartRemove(ctx context.Context, req RemoveRequest) (*Job, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	fp := strings.TrimSpace(req.Fingerprint)
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) == len("SHA256:") {
		return nil, fmt.Errorf("invalid key fingerprint %q: a SHA256 fingerprint is expected", req.Fingerprint)
	}
	if len(req.HostIDs) == 0 {
		return nil, errors.New("no hosts selected")
	}
	selected, err := e.selectHosts(req.HostIDs)
	if err != nil {
		return nil, err
	}
	if err := e.checkNoJobDependsOn(fp); err != nil {
		return nil, err
	}

	now := e.now()
	id, err := newJobID(now)
	if err != nil {
		return nil, err
	}
	job := &Job{
		ID:                id,
		CreatedAt:         now.UTC(),
		Kind:              JobKindRemove,
		State:             JobRunning,
		RemoveFingerprint: fp,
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

	if err := e.acquire(job.ID); err != nil {
		return nil, err
	}
	defer e.release(job.ID)

	// The job reaches the disk before any host is touched.
	r := &run{e: e, job: job}
	r.mu.Lock()
	err = r.saveLocked()
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	all := make([]int, len(job.Hosts))
	for i := range all {
		all[i] = i
	}
	return e.execute(ctx, r, nil, all, nil)
}

// checkNoJobDependsOn refuses to remove a key that an unfinished job still
// works with: the old or new key of a rotation that is not finished, or the
// key of another remove job that is running or has hosts in progress.
func (e *Engine) checkNoJobDependsOn(fp string) error {
	jobs, err := e.Store.List()
	if err != nil {
		return err
	}
	for _, j := range jobs {
		switch {
		case j.IsRemove() && j.RemoveFingerprint == fp && removeUnfinished(j):
			return fmt.Errorf("job %s is already removing %s; resume, retry or revert it first", j.ID, fp)
		case j.IsRotate() && (j.State == JobRunning || j.State == JobAwaitingFinalize) &&
			(j.OldKey.Fingerprint == fp || j.NewFingerprint == fp):
			return fmt.Errorf("job %s is rotating the key %s; finish or revert it first", j.ID, fp)
		}
	}
	return nil
}

// removeUnfinished reports whether a remove job is running or has a host
// in progress.
func removeUnfinished(j *Job) bool {
	if j.State == JobRunning {
		return true
	}
	if j.State != JobCompleted {
		return false
	}
	for _, h := range j.Hosts {
		if h.State.inProgress() {
			return true
		}
	}
	return false
}

// removeStep runs the removal state machine for host i of a remove job.
func (e *Engine) removeStep(ctx context.Context, r *run, conn Connector, i int) {
	r.mu.Lock()
	s := &hostStep{
		r:        r,
		i:        i,
		hostID:   r.job.Hosts[i].HostID,
		conn:     conn,
		removeFP: r.job.RemoveFingerprint,
		timeout:  e.hostTimeout(),
		now:      e.now,
	}
	r.mu.Unlock()
	if ctx.Err() != nil {
		return // not started; Resume will run it
	}
	unlock, err := e.lockHost(ctx, r.host(i))
	if err != nil {
		return // cancelled while another step held the server; not started
	}
	defer unlock()
	s.runRemove(ctx)
}

// runRemove removes the key from one host:
//
//	edit := Connect(default)                 kept open until the end
//	read authorized_keys; symlink → Unsupported
//	key absent: if this job may have removed it (Removing), go on to
//	    verify; otherwise → Skipped (nothing to remove)
//	lockout guards (removeGuards)            failure → Skipped
//	back up once (BackupPath)                → BackedUp
//	record OldLines/OldLineIndexes           → Removing
//	remove every line of the key, write
//	    known not written → Failed (or Unsupported)
//	verify: a new connection with Only(the key edit logged in with)
//	    failure → through the still-open edit session, put the lines
//	              back where they were       → Failed
//	                                         → Done; close edit
//
// The job is saved before the write, so after an interruption the host is
// Removing and Resume looks at the file again. From the write on, the job's
// cancellation no longer stops the step: the verification, or putting the
// lines back, still runs, bounded by timeouts. A write whose outcome is
// unknown is never reported as done or restored: the host stays Removing
// with the reason in Error.
func (s *hostStep) runRemove(ctx context.Context) {
	if s.r.host(s.i).Error != "" {
		s.keep(nil)
	}

	edit, err := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{})
	if err != nil {
		s.stopRemoveUnchanged(ctx, err)
		return
	}
	defer edit.Close()

	data, info, err := s.read(ctx, edit)
	if err != nil {
		s.stopRemoveUnchanged(ctx, err)
		return
	}
	if info.IsSymlink {
		s.stopRemoveUnchanged(ctx, errSymlink)
		return
	}
	f := authkeys.Parse(data)
	idx := f.IndexOf(s.removeFP)
	if len(idx) == 0 {
		if s.r.host(s.i).State == HostRemoving {
			// This job may have removed the lines; prove access or put
			// them back.
			s.verifyRemoval(ctx, edit, f, nil, nil, false, false)
			return
		}
		s.set(HostSkipped, errors.New("the key is not in ~/.ssh/authorized_keys; there is nothing to remove"))
		return
	}

	signer, err := s.removeGuards(edit, f)
	if err != nil {
		s.refuse(err)
		return
	}

	// Back up once per job; the first backup holds the original file.
	if s.r.host(s.i).BackupPath == "" {
		if ctx.Err() != nil {
			s.stopRemoveUnchanged(ctx, ctx.Err())
			return
		}
		c, cancel := s.opCtx(ctx)
		p, err := edit.Backup(c, appdata.Timestamp(s.now()))
		cancel()
		if err != nil {
			s.stopRemoveUnchanged(ctx, fmt.Errorf("back up authorized_keys: %w", err))
			return
		}
		if err := s.r.update(s.i, func(h *HostJob) {
			h.BackupPath = p
			if h.State != HostRemoving {
				h.State = HostBackedUp
			}
		}); err != nil {
			s.keep(err)
			return
		}
	}
	if ctx.Err() != nil {
		s.stopRemoveUnchanged(ctx, ctx.Err())
		return
	}

	// Record what is about to change before changing it.
	removed, authed := raws(f, idx), edit.AuthedWith()
	if err := s.r.update(s.i, func(h *HostJob) {
		h.OldLines, h.OldLineIndexes, h.OldLineIndex = removed, idx, idx[0]
		h.VerifiedWith = authed
		h.State = HostRemoving
	}); err != nil {
		s.keep(err)
		return
	}
	f.RemoveFingerprint(s.removeFP)
	out := f.Bytes()

	// From the write on, verify or put the lines back even if the job is
	// cancelled.
	dctx, cancel := s.detached(ctx)
	defer cancel()
	ctx = dctx
	unconfirmed := false
	stale := false // the write's outcome is unknown and it may still land
	if late, err := s.write(ctx, edit, out, info); err != nil {
		if late {
			switch replaced, known := s.settle(ctx, err); {
			case !known:
				// It may still land at any time: verify as if the key is
				// gone, but never call the removal confirmed, and never
				// trust a re-read.
				unconfirmed, stale = true, true
			case !replaced:
				s.notRemoved(fmt.Errorf("remove the key: %w", err))
				return
			}
			// Otherwise it landed late.
		} else {
			again, ainfo, rerr := s.read(ctx, edit)
			switch {
			case !conclusive(ainfo, rerr):
				unconfirmed = true
			case count(again, s.removeFP) > 0:
				s.notRemoved(fmt.Errorf("remove the key: %w", err))
				return
			}
			// Otherwise the write went through after all.
		}
	}
	s.verifyWith(ctx, edit, signer, data, out, unconfirmed, stale)
}

// removeGuards checks the lockout guards on the file before the removal and
// returns the signer that must prove access afterwards:
//
//  1. the key to remove is not the key the editing session logged in with;
//  2. that key stays in the file and rossh holds a usable signer for it,
//     so a fresh login can prove the user keeps access (the proof itself
//     is the verification after the write);
//  3. the key to remove is not the only key in the file.
func (s *hostStep) removeGuards(edit Session, f *authkeys.File) (ssh.Signer, error) {
	if edit.AuthedWith() == s.removeFP {
		return nil, errors.New("this is the key rossh logged in with to this host, so removing it could lock you out; make sure another key you hold works here first")
	}
	others := 0
	for _, l := range f.Lines {
		if l.IsKey && l.Fingerprint != s.removeFP {
			others++
		}
	}
	if others == 0 {
		return nil, errors.New("it is the only key in ~/.ssh/authorized_keys; removing it would leave no key in the file")
	}
	return s.accessKey(edit, f)
}

// accessKey returns the signer that proves the user keeps access to a host
// whose file, without the key being removed, is f: the key the editing
// session logged in with, which must be in f and loadable.
func (s *hostStep) accessKey(edit Session, f *authkeys.File) (ssh.Signer, error) {
	return accessSigner(edit, f, map[string]bool{s.removeFP: true})
}

// accessSigner returns the signer that proves the user keeps access to a
// host whose file, after the keys in removed are taken out, is f: the key
// the editing session logged in with, which must not be removed, must be in
// f and must be loadable. Removals and grant rollbacks share it.
func accessSigner(edit Session, f *authkeys.File, removed map[string]bool) (ssh.Signer, error) {
	authed := edit.AuthedWith()
	switch {
	case authed == "":
		return nil, errors.New("the server let rossh in without a key, so rossh cannot prove that a key you hold still works after the removal")
	case removed[authed]:
		return nil, errors.New("this is the key rossh logged in with to this host, so removing it could lock you out")
	case len(f.IndexOf(authed)) == 0:
		return nil, fmt.Errorf("the key rossh logged in with (%s) is not in ~/.ssh/authorized_keys (it may come from another AuthorizedKeysFile or command), so rossh cannot prove that a key you hold still works after the removal", authed)
	}
	signer := edit.AuthedSigner()
	if signer == nil || ssh.FingerprintSHA256(signer.PublicKey()) != authed {
		return nil, fmt.Errorf("no usable local key to prove access after the removal: rossh cannot use the key it logged in with (%s) for a separate login", authed)
	}
	return signer, nil
}

// refuse records a guard failure. Nothing was written in this run; a host
// that is still Removing from an earlier run may have a write of that run
// pending, so it stays in progress.
func (s *hostStep) refuse(err error) {
	if s.r.host(s.i).State == HostRemoving {
		s.keep(err)
		return
	}
	s.set(HostSkipped, err)
}

// stopRemoveUnchanged ends the step after a failure that changed nothing in
// this run.
func (s *hostStep) stopRemoveUnchanged(ctx context.Context, err error) {
	state := s.r.host(s.i).State
	switch {
	case ctx.Err() != nil:
		s.keep(interrupted(ctx.Err()))
	case state == HostRemoving:
		s.keep(err)
	case isUnsupported(err):
		s.set(HostUnsupported, err)
	default:
		s.set(HostFailed, err)
	}
}

// notRemoved records a removal write that is known not to have changed the
// file.
func (s *hostStep) notRemoved(err error) {
	if isUnsupported(err) {
		s.set(HostUnsupported, err)
		return
	}
	s.set(HostFailed, fmt.Errorf("%w; nothing was changed", err))
}

// verifyRemoval proves access to a host whose file f no longer holds the
// key, when an earlier run of this job removed it (or may have) and did not
// finish. If access cannot be proven, the lines are put back.
func (s *hostStep) verifyRemoval(ctx context.Context, edit Session, f *authkeys.File, before, wrote []byte, unconfirmed, stale bool) {
	signer, err := s.accessKey(edit, f)
	if err != nil {
		s.restoreRemoved(ctx, edit, nil, nil, false, err)
		return
	}
	if err := s.r.update(s.i, func(h *HostJob) { h.VerifiedWith = edit.AuthedWith() }); err != nil {
		s.keep(err)
		return
	}
	dctx, cancel := s.detached(ctx)
	defer cancel()
	s.verifyWith(dctx, edit, signer, before, wrote, unconfirmed, stale)
}

// verifyWith logs in on a brand-new connection with signer only. On success
// the host is done, unless the removal could not be confirmed; on failure
// the removed lines are put back.
func (s *hostStep) verifyWith(ctx context.Context, edit Session, signer ssh.Signer, before, wrote []byte, unconfirmed, stale bool) {
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	if err := s.r.e.verifyKey(ctx, s.conn, s.hostID, signer); err != nil {
		s.restoreRemoved(ctx, edit, before, wrote, stale, fmt.Errorf("verification with the key rossh logged in with (%s) failed: %w", fp, err))
		return
	}
	if unconfirmed {
		s.keep(fmt.Errorf("the key rossh logged in with (%s) still works, but whether the key was removed is unknown: the write did not finish in time or could not be confirmed; resume or retry this host", fp))
		return
	}
	// Done only if the key is really gone now: something outside this
	// step (another tool, a late write) may have changed the file.
	cur, info, err := s.read(ctx, edit)
	switch {
	case !conclusive(info, err):
		s.keep(fmt.Errorf("the key rossh logged in with (%s) still works, but re-reading ~/.ssh/authorized_keys to confirm the removal failed (%s); resume or retry this host", fp, inconclusive(info, err)))
	case count(cur, s.removeFP) > 0:
		s.set(HostPartial, fmt.Errorf("the key rossh logged in with (%s) still works, but the removed key is still present in ~/.ssh/authorized_keys (file changed concurrently?); retry this host", fp))
	default:
		s.set(HostDone, nil)
	}
}

// reinsertRemoved puts h's removed lines back into f at their original
// positions (older records without per-line positions: together at the
// first one). It does nothing if the key is already in f.
func reinsertRemoved(f *authkeys.File, h HostJob) {
	if len(h.OldLineIndexes) == len(h.OldLines) {
		f.ReinsertAt(h.OldLines, h.OldLineIndexes)
		return
	}
	f.Reinsert(h.OldLines, h.OldLineIndex)
}

// restoreRemoved puts the removed lines back after access could not be
// proven. It uses the still-open edit session, which logged in before the
// removal, and falls back to a fresh login only if that session is
// unusable. It runs to completion even if the job is cancelled.
//
// editStale means the removal write was abandoned in flight and its outcome
// could not be learned: it may still land at any moment, so no read can
// prove the lines are back. rossh writes them back through a fresh session
// as a best effort but never reports them restored.
//
// Unless the lines are confirmed back, the host stays Removing with the
// error, so it never reads as failed (unchanged) or done.
func (s *hostStep) restoreRemoved(ctx context.Context, edit Session, before, wrote []byte, editStale bool, cause error) {
	ctx, cancel := s.detached(ctx)
	defer cancel()
	h := s.r.host(s.i)

	restore := func(sess Session) error {
		cur, info, err := s.read(ctx, sess)
		switch {
		case err != nil:
			return err
		case info.IsSymlink:
			return errSymlink
		case !info.Exists:
			return errors.New("~/.ssh/authorized_keys no longer exists")
		case count(cur, s.removeFP) > 0:
			return nil
		}
		var out []byte
		if before != nil && bytes.Equal(cur, wrote) {
			out = before // exactly the file before the removal
		} else {
			if len(h.OldLines) == 0 {
				return errors.New("the job has no record of the removed lines")
			}
			f := authkeys.Parse(cur)
			reinsertRemoved(f, h)
			out = f.Bytes()
		}
		if inFlight, err := s.write(ctx, sess, out, info); err != nil {
			if inFlight {
				if replaced, known := s.settle(ctx, err); known && replaced {
					return nil
				}
				return err
			}
			if again, ainfo, rerr := s.read(ctx, sess); conclusive(ainfo, rerr) && count(again, s.removeFP) > 0 {
				return nil
			}
			return err
		}
		return nil
	}

	err := errors.New("the removal had not finished on the editing connection")
	if !editStale {
		err = restore(edit)
	}
	if err != nil {
		// The edit session is unusable or proves nothing; release it
		// before logging in again.
		edit.Close()
		sess, cerr := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{})
		if cerr != nil {
			err = errors.Join(err, cerr)
		} else {
			if rerr := restore(sess); rerr != nil {
				err = errors.Join(err, rerr)
			} else {
				err = nil
			}
			sess.Close()
		}
	}
	switch {
	case editStale:
		attempt := "rossh wrote them back through a new connection"
		if err != nil {
			attempt = fmt.Sprintf("writing them back failed too: %v", err)
		}
		s.keep(fmt.Errorf("%v; removing the key timed out and its outcome is unknown, so rossh cannot confirm the removed lines are in ~/.ssh/authorized_keys (%s); check the host, then retry it", cause, attempt))
	case err != nil:
		s.keep(fmt.Errorf("%v, and the removed lines could not be put back (%v); retry this host", cause, err))
	default:
		s.set(HostFailed, fmt.Errorf("%w; the removed lines were put back", cause))
	}
}

// rollbackRemove rolls back one host of a remove job: the removed lines go
// back at their original positions if the key is missing. Adding lines can
// never take access away, so no login proof is needed.
func (e *Engine) rollbackRemove(ctx context.Context, job *Job, hostID string) error {
	if job.State != JobRunning && job.State != JobCompleted {
		return fmt.Errorf("job %s is %s; its hosts cannot be rolled back", job.ID, job.State)
	}
	i := job.hostIndex(hostID)
	if i < 0 {
		return fmt.Errorf("host %q is not part of job %s", hostID, job.ID)
	}
	if err := removeRollbackable(job.Hosts[i]); err != nil {
		return err
	}
	return e.rollbackRemoveHost(ctx, &run{e: e, job: job}, i)
}

// removeRollbackable reports why host h of a remove job cannot be rolled
// back, or nil.
func removeRollbackable(h HostJob) error {
	switch {
	case h.State == HostRolledBack:
		return fmt.Errorf("%s is already rolled back", h.Alias)
	case len(h.OldLines) == 0:
		return fmt.Errorf("nothing was removed from %s, so there is nothing to roll back", h.Alias)
	}
	return nil
}

func (e *Engine) rollbackRemoveHost(ctx context.Context, r *run, i int) error {
	h := r.host(i)
	fp := r.job.RemoveFingerprint
	unlock, err := e.lockHost(ctx, h)
	if err != nil {
		return fmt.Errorf("roll back %s: %w", h.Alias, err)
	}
	defer unlock()
	fail := func(err error) error {
		err = fmt.Errorf("roll back %s: %w", h.Alias, err)
		r.update(i, func(hj *HostJob) { hj.Error = err.Error() })
		return err
	}
	edit, err := e.Connector.Connect(ctx, h.HostID, sshclient.AuthMode{})
	if err != nil {
		return fail(err)
	}
	defer edit.Close()
	ed := &editor{e: e, ctx: ctx, sess: edit}
	f, info, err := ed.read()
	if err != nil {
		return fail(err)
	}
	if len(f.IndexOf(fp)) == 0 {
		reinsertRemoved(f, h)
		if err := ed.write(f, info, func(g *authkeys.File) bool { return len(g.IndexOf(fp)) > 0 }); err != nil {
			return fail(fmt.Errorf("put the removed lines back: %w", err))
		}
	}
	return r.update(i, func(hj *HostJob) {
		hj.State, hj.Error = HostRolledBack, ""
	})
}

// revertRemove rolls back every host of a remove job from which lines may
// have been removed, and marks the job reverted once all succeeded.
func (e *Engine) revertRemove(ctx context.Context, job *Job) error {
	if job.State != JobRunning && job.State != JobCompleted {
		return fmt.Errorf("job %s is %s and cannot be reverted", job.ID, job.State)
	}
	r := &run{e: e, job: job}
	var idx []int
	for i, h := range job.Hosts {
		if removeRollbackable(h) == nil {
			idx = append(idx, i)
		}
	}
	var mu sync.Mutex
	var errs []error
	e.forEach(ctx, idx, func(i int) {
		if err := e.rollbackRemoveHost(ctx, r, i); err != nil {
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
	r.mu.Lock()
	defer r.mu.Unlock()
	job.State = JobReverted
	return r.saveLocked()
}
