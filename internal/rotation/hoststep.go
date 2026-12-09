package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

// recoveryFactor scales the host timeout for steps that must finish even
// when the job is cancelled: confirming or undoing the removal of the old
// key. They include a fresh login.
const recoveryFactor = 3

var (
	errSymlink       = fmt.Errorf("~/.ssh/authorized_keys %w", remote.ErrSymlink)
	errOldKeyMissing = errors.New("old key not found in ~/.ssh/authorized_keys (is a custom AuthorizedKeysFile in use?)")
)

// isUnsupported reports errors that make a host unsupported when nothing
// has been changed on it yet.
func isUnsupported(err error) bool {
	for _, target := range []error{
		remote.ErrSymlink, remote.ErrNotRegular, remote.ErrForeignOwner,
		remote.ErrAtomicReplaceUnsupported, sshclient.ErrProxyCommandUnsupported,
		errOldKeyMissing,
	} {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

// touched reports whether rossh's new key may be in the host's file, so a
// failure can no longer be reported as "nothing changed".
func (s HostState) touched() bool {
	switch s {
	case HostNewAdded, HostVerified, HostPartial, HostDone:
		return true
	}
	return false
}

// hostStep runs the verify-before-remove state machine for one host:
//
//	edit := Connect(default)                 kept open until the end
//	read authorized_keys; symlink or neither key present → Unsupported
//	back up once (BackupPath)                → BackedUp
//	if the new key is absent: record OldLines/NewLine, insert the new
//	line after the first old line, write     → NewAdded
//	verify: a new connection with Only(new), ping
//	    failure → remove the new line again  → Failed (old untouched)
//	                                         → Verified
//	re-read; if the old key is present: record OldLines, remove, write
//	    failure → Partial (both keys present)
//	verify again with a new connection
//	    failure → through the still-open edit session, re-insert
//	              OldLines at OldLineIndex   → Failed
//	                                         → Done; close edit
//
// Every step looks at the file as it is, so running it again after an
// interruption continues where the host is. The job is saved after every
// state change, and what is about to be written is saved before the write.
// Once the old key has been removed, the job's cancellation no longer stops
// the step: the final verification, or restoring the old key, still runs,
// bounded by timeouts.
type hostStep struct {
	r         *run
	i         int
	hostID    string
	conn      Connector
	newSigner ssh.Signer
	oldFP     string
	newFP     string
	// removeFP is the key a remove job removes (see runRemove); empty in
	// a rotation.
	removeFP string
	timeout  time.Duration
	now      func() time.Time
}

func (e *Engine) hostStep(ctx context.Context, r *run, conn Connector, signer ssh.Signer, i int) {
	r.mu.Lock()
	s := &hostStep{
		r:         r,
		i:         i,
		hostID:    r.job.Hosts[i].HostID,
		conn:      conn,
		newSigner: signer,
		oldFP:     r.job.OldKey.Fingerprint,
		newFP:     r.job.NewFingerprint,
		timeout:   e.hostTimeout(),
		now:       e.now,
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
	s.run(ctx)
}

// set records a new state and error.
func (s *hostStep) set(state HostState, err error) {
	s.r.update(s.i, func(h *HostJob) {
		h.State = state
		h.Error = errText(err)
	})
}

// keep records err but leaves the state as it is: the host was interrupted
// or its outcome is not known, and Resume or Retry will look again.
func (s *hostStep) keep(err error) {
	s.r.update(s.i, func(h *HostJob) { h.Error = errText(err) })
}

// inconclusive describes why a re-read proves nothing.
func inconclusive(info remote.FileInfo, err error) string {
	switch {
	case err != nil:
		return err.Error()
	case info.IsSymlink:
		return "authorized_keys is now a symlink"
	default:
		return "authorized_keys no longer exists"
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func interrupted(err error) error {
	return fmt.Errorf("interrupted (%w); resume the job to continue", err)
}

// stopUnchanged ends the step after a failure that changed nothing in this
// run.
func (s *hostStep) stopUnchanged(ctx context.Context, err error) {
	state := s.r.host(s.i).State
	switch {
	case ctx.Err() != nil:
		s.keep(interrupted(ctx.Err()))
	case state.touched():
		s.keep(err)
	case isUnsupported(err):
		s.set(HostUnsupported, err)
	default:
		s.set(HostFailed, err)
	}
}

func (s *hostStep) opCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, s.timeout)
}

// detached returns a context that ignores ctx's cancellation, for steps that
// must not be abandoned half-way.
func (s *hostStep) detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), recoveryFactor*s.timeout)
}

func (s *hostStep) read(ctx context.Context, sess Session) ([]byte, remote.FileInfo, error) {
	c, cancel := s.opCtx(ctx)
	defer cancel()
	return sess.ReadAuthorizedKeys(c)
}

// write replaces authorized_keys through sess. inFlight reports that the
// write failed because it ran out of time (or was cancelled): the request
// may still be running on the session and land later, so reading the file
// again on that session proves nothing.
func (s *hostStep) write(ctx context.Context, sess Session, data []byte, info remote.FileInfo) (inFlight bool, err error) {
	c, cancel := s.opCtx(ctx)
	defer cancel()
	err = sess.WriteAuthorizedKeys(c, data, info.Mode)
	return err != nil && c.Err() != nil, err
}

// settle learns the real outcome of a write that was still in flight when
// it gave up (write reported inFlight): it waits, bounded by recoveryFactor
// times the host timeout and whatever the job's cancellation, for the
// transport to report whether the file was replaced. known is false when
// the transport cannot tell or the wait ran out; a re-read proves nothing
// then, since the write may still land after it.
func (s *hostStep) settle(ctx context.Context, err error) (replaced, known bool) {
	var pe *remote.PendingWriteError
	if !errors.As(err, &pe) {
		return false, false
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryFactor*s.timeout)
	defer cancel()
	return pe.Wait(c)
}

// conclusive reports whether a re-read shows the real file: it succeeded
// and found a regular file. A symlink reads as empty and a missing file
// holds no keys, so neither proves what a failed write did.
func conclusive(info remote.FileInfo, err error) bool {
	return err == nil && info.Exists && !info.IsSymlink
}

// verify logs in on a brand-new connection with the new key only and makes
// a round trip.
func (s *hostStep) verify(ctx context.Context) error {
	v, err := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{Only: s.newSigner})
	if err != nil {
		return err
	}
	defer v.Close()
	if got := v.AuthedWith(); got != s.newFP {
		return fmt.Errorf("the verification login was authenticated by %q, not by the new key", got)
	}
	c, cancel := s.opCtx(ctx)
	defer cancel()
	return v.Ping(c)
}

func count(data []byte, fp string) int {
	return len(authkeys.Parse(data).IndexOf(fp))
}

func raws(f *authkeys.File, idx []int) []string {
	out := make([]string, len(idx))
	for i, j := range idx {
		out[i] = f.Lines[j].Raw
	}
	return out
}

func (s *hostStep) run(ctx context.Context) {
	if s.r.host(s.i).Error != "" {
		s.keep(nil)
	}

	edit, err := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{})
	if err != nil {
		s.stopUnchanged(ctx, err)
		return
	}
	defer edit.Close()

	data, info, err := s.read(ctx, edit)
	if err != nil {
		s.stopUnchanged(ctx, err)
		return
	}
	if info.IsSymlink {
		s.stopUnchanged(ctx, errSymlink)
		return
	}
	f := authkeys.Parse(data)
	old, added := f.IndexOf(s.oldFP), f.IndexOf(s.newFP)
	if len(old) == 0 && len(added) == 0 {
		if s.r.host(s.i).State.touched() {
			s.keep(errors.New("neither the old nor the new key is in ~/.ssh/authorized_keys any more"))
			return
		}
		s.stopUnchanged(ctx, errOldKeyMissing)
		return
	}

	// Back up once per job; the first backup holds the original file.
	if s.r.host(s.i).BackupPath == "" {
		if ctx.Err() != nil {
			s.stopUnchanged(ctx, ctx.Err())
			return
		}
		c, cancel := s.opCtx(ctx)
		p, err := edit.Backup(c, appdata.Timestamp(s.now()))
		cancel()
		if err != nil {
			s.stopUnchanged(ctx, fmt.Errorf("back up authorized_keys: %w", err))
			return
		}
		if err := s.r.update(s.i, func(h *HostJob) {
			h.BackupPath = p
			if !h.State.touched() {
				h.State = HostBackedUp
			}
		}); err != nil {
			s.keep(err)
			return
		}
	}

	if !s.addNewKey(ctx, edit, data, info, f, old, added) {
		return
	}
	s.verifyAndRemove(ctx, edit)
}

// addNewKey makes sure the new key is in the file, adding it after the
// first old line if needed. It reports whether the step should go on.
func (s *hostStep) addNewKey(ctx context.Context, edit Session, data []byte, info remote.FileInfo, f *authkeys.File, old, added []int) bool {
	var before, wrote []byte // set when this run adds the line

	if len(added) == 0 {
		if ctx.Err() != nil {
			s.stopUnchanged(ctx, ctx.Err())
			return false
		}
		first := f.Lines[old[0]]
		newLine := authkeys.FormatLine(first.Options, s.newSigner.PublicKey(), authkeys.NextComment(first.Comment, s.now()))
		oldLines, oldIdx := raws(f, old), old[0]
		// Record what is about to change before changing it.
		if err := s.r.update(s.i, func(h *HostJob) {
			h.OldLines, h.OldLineIndex, h.NewLine = oldLines, oldIdx, newLine
		}); err != nil {
			s.keep(err)
			return false
		}
		f.InsertAfter(oldIdx, newLine)
		out := f.Bytes()
		inFlight, err := s.write(ctx, edit, out, info)
		switch {
		case err == nil:
			before, wrote = data, out
		case inFlight:
			switch replaced, known := s.settle(ctx, err); {
			case !known:
				s.keep(fmt.Errorf("add the new key: %w; the write did not finish in time, so whether authorized_keys changed is unknown", err))
				return false
			case !replaced:
				s.stopUnchanged(ctx, fmt.Errorf("add the new key: %w", err))
				return false
			}
			before, wrote = data, out // it landed late
		default:
			// The outcome of a failed write is unknown: look again.
			cur, cinfo, rerr := s.read(ctx, edit)
			switch {
			case !conclusive(cinfo, rerr):
				s.keep(fmt.Errorf("add the new key: %v; whether authorized_keys changed is unknown (%s)", err, inconclusive(cinfo, rerr)))
				return false
			case count(cur, s.newFP) == 0:
				s.stopUnchanged(ctx, fmt.Errorf("add the new key: %w", err))
				return false
			}
			// The write went through after all.
		}
	}

	if err := s.r.update(s.i, func(h *HostJob) {
		h.State = HostNewAdded
		if len(added) > 0 { // added by an earlier run
			if h.NewLine == "" {
				h.NewLine = f.Lines[added[0]].Raw
			}
			if len(h.OldLines) == 0 && len(old) > 0 {
				h.OldLines, h.OldLineIndex = raws(f, old), old[0]
			}
		}
	}); err != nil {
		s.keep(err)
		return false
	}

	if ctx.Err() != nil {
		s.keep(interrupted(ctx.Err()))
		return false
	}
	if err := s.verify(ctx); err != nil {
		if ctx.Err() != nil {
			// Not a verdict on the new key; the old key is untouched.
			s.keep(interrupted(ctx.Err()))
			return false
		}
		s.undoAdd(ctx, edit, before, wrote, err)
		return false
	}
	s.set(HostVerified, nil)
	return true
}

// undoAdd removes the new key after its verification failed. The old key
// was never touched.
func (s *hostStep) undoAdd(ctx context.Context, edit Session, before, wrote []byte, verr error) {
	failed := fmt.Errorf("verification with the new key failed: %w", verr)
	cur, info, err := s.read(ctx, edit)
	if err != nil {
		s.keep(fmt.Errorf("%w; the new key could not be removed again: %v", failed, err))
		return
	}
	f := authkeys.Parse(cur)
	switch {
	case len(f.IndexOf(s.newFP)) == 0:
		s.set(HostFailed, failed)
		return
	case len(f.IndexOf(s.oldFP)) == 0:
		// Something else removed the old key; never remove what may be
		// the last key the user holds.
		s.keep(fmt.Errorf("%w; the old key is no longer in authorized_keys, so the new key was left in place", failed))
		return
	}
	var out []byte
	if before != nil && bytes.Equal(cur, wrote) {
		out = before // exactly the file as it was
	} else {
		f.RemoveFingerprint(s.newFP)
		out = f.Bytes()
	}
	if inFlight, err := s.write(ctx, edit, out, info); err != nil {
		if inFlight {
			if replaced, known := s.settle(ctx, err); !known || !replaced {
				s.keep(fmt.Errorf("%w; removing the new key again did not finish in time: %v", failed, err))
				return
			}
		} else if again, ainfo, rerr := s.read(ctx, edit); !conclusive(ainfo, rerr) || count(again, s.newFP) > 0 {
			s.keep(fmt.Errorf("%w; the new key could not be removed again: %v", failed, err))
			return
		}
	}
	s.set(HostFailed, fmt.Errorf("%w; the new key was removed again", failed))
}

// verifyAndRemove removes the old key once the new one is verified, then
// verifies again, restoring the old key through the still-open edit session
// if that fails.
func (s *hostStep) verifyAndRemove(ctx context.Context, edit Session) {
	if ctx.Err() != nil {
		s.keep(interrupted(ctx.Err()))
		return
	}
	cur, info, err := s.read(ctx, edit)
	switch {
	case err != nil && ctx.Err() != nil:
		s.keep(interrupted(ctx.Err()))
		return
	case err != nil:
		s.set(HostPartial, fmt.Errorf("read authorized_keys before removing the old key: %w", err))
		return
	case info.IsSymlink:
		s.set(HostPartial, errSymlink)
		return
	case !info.Exists:
		s.keep(errors.New("~/.ssh/authorized_keys disappeared after the new key was verified"))
		return
	}
	f := authkeys.Parse(cur)
	old := f.IndexOf(s.oldFP)

	var before, wrote []byte // set when this run removes the old key
	critical := false
	unconfirmed := false
	stale := false // the removal's outcome is unknown and it may still land
	if len(old) > 0 {
		if len(f.IndexOf(s.newFP)) == 0 {
			s.set(HostFailed, errors.New("the new key is no longer in ~/.ssh/authorized_keys, so the old key was kept"))
			return
		}
		oldLines, oldIdx := raws(f, old), old[0]
		if err := s.r.update(s.i, func(h *HostJob) {
			h.OldLines, h.OldLineIndex = oldLines, oldIdx
		}); err != nil {
			s.set(HostPartial, fmt.Errorf("old key not removed: %w", err))
			return
		}
		f.RemoveFingerprint(s.oldFP)
		out := f.Bytes()

		// From the removal on, finish the final verification or restore
		// the old key even if the job is cancelled.
		dctx, cancel := s.detached(ctx)
		defer cancel()
		ctx, critical = dctx, true
		if late, err := s.write(ctx, edit, out, info); err != nil {
			if late {
				switch replaced, known := s.settle(ctx, err); {
				case !known:
					// The write may still land at any time: verify as
					// if the old key is gone, but never call the removal
					// confirmed, and never trust a re-read.
					unconfirmed, stale = true, true
				case !replaced:
					s.set(HostPartial, fmt.Errorf("remove the old key: %w", err))
					return
				}
				// Otherwise it landed late: the removal is confirmed.
			} else {
				again, ainfo, rerr := s.read(ctx, edit)
				switch {
				case !conclusive(ainfo, rerr):
					// The old key may or may not be gone: verify as if
					// it is.
					unconfirmed = true
				case count(again, s.oldFP) > 0:
					s.set(HostPartial, fmt.Errorf("remove the old key: %w", err))
					return
				}
			}
		}
		before, wrote = cur, out
	}

	if err := s.verify(ctx); err != nil {
		if !critical && ctx.Err() != nil {
			s.keep(interrupted(ctx.Err()))
			return
		}
		s.restoreOld(ctx, edit, before, wrote, stale, err)
		return
	}
	if unconfirmed {
		s.set(HostPartial, errors.New("the new key is verified, but rossh could not confirm that the old key was removed"))
		return
	}
	s.set(HostDone, nil)
}

// restoreOld puts the old key back after the final verification failed. It
// uses the still-open edit session, which logged in before the old key was
// removed, and falls back to a fresh login (which may use the staged key)
// only if that session is unusable. restoreOld runs to completion even if
// the job is cancelled.
//
// editStale means the removal of the old key was abandoned in flight and
// its outcome could not be learned: it may still land at any moment, even
// after the connection is closed, since closing does not wait for the
// server. No read can then prove the old key is back, so rossh puts it back
// through a fresh session as a best effort but never reports it restored.
//
// When the old key cannot be confirmed back, the host is downgraded to
// HostNewAdded with the error: the new key failed its final verification,
// so the host must never read as having a proven new key.
func (s *hostStep) restoreOld(ctx context.Context, edit Session, before, wrote []byte, editStale bool, verr error) {
	ctx, cancel := s.detached(ctx)
	defer cancel()
	h := s.r.host(s.i)

	restore := func(sess Session) error {
		cur, info, err := s.read(ctx, sess)
		if err != nil {
			return err
		}
		if info.IsSymlink {
			return errSymlink
		}
		if count(cur, s.oldFP) > 0 {
			return nil
		}
		var out []byte
		if before != nil && bytes.Equal(cur, wrote) {
			out = before // exactly the file before the removal
		} else {
			if len(h.OldLines) == 0 {
				return errors.New("the job has no record of the old key's lines")
			}
			f := authkeys.Parse(cur)
			f.Reinsert(h.OldLines, h.OldLineIndex)
			out = f.Bytes()
		}
		if inFlight, err := s.write(ctx, sess, out, info); err != nil {
			if inFlight {
				if replaced, known := s.settle(ctx, err); known && replaced {
					return nil
				}
				return err
			}
			if again, ainfo, rerr := s.read(ctx, sess); conclusive(ainfo, rerr) && count(again, s.oldFP) > 0 {
				return nil
			}
			return err
		}
		return nil
	}

	err := errors.New("the removal of the old key had not finished on the editing connection")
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
		attempt := "it was put back through a new connection"
		if err != nil {
			attempt = fmt.Sprintf("putting it back failed too: %v", err)
		}
		s.set(HostNewAdded, fmt.Errorf("final verification with the new key failed (%v); removing the old key timed out and its outcome is unknown, so rossh cannot confirm the old key is in authorized_keys (%s); check the host, then retry it", verr, attempt))
	case err != nil:
		s.set(HostNewAdded, fmt.Errorf("final verification with the new key failed (%v) and the old key could not be restored (%v); retry this host", verr, err))
	default:
		s.set(HostFailed, fmt.Errorf("final verification with the new key failed: %w; the old key was restored", verr))
	}
}
