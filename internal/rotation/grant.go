package rotation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/sshclient"
)

// errNoAuthorizedKeys makes a host unsupported for a grant: rossh logged
// in, but not with a key from ~/.ssh/authorized_keys, so a line added there
// may never be read.
var errNoAuthorizedKeys = errors.New("~/.ssh/authorized_keys does not exist, so the server reads keys from somewhere else (custom AuthorizedKeysFile?); rossh did not create it")

// errNoExpirySupport is the reason a host is skipped when the keys must
// expire and the server may not honour expiry-time.
const errNoExpirySupport = "server does not support expiry-time; not granted"

// StartGrant persists a new grant job and only then adds the keys of req to
// the selected hosts' authorized_keys (design: "Grant access"). Local keys,
// ssh_config and ssh-agent are never touched. It returns the job as it
// stands when every host has run, in JobCompleted; host outcomes are
// recorded in the job, not returned. If ctx is cancelled, hosts that were
// not finished keep their state for Resume, the job stays JobRunning and
// ctx's error is returned with it.
//
// Per host, under the endpoint's locks: authorized_keys is backed up, one
// line per key that is not there yet is appended (no existing line is ever
// changed or moved), and the change stays only once a brand-new connection
// with the user's own key logs in and a re-read shows the new lines exactly
// once and every other line unchanged. A key already present is not added
// again. If the keys must expire and the server is not OpenSSH 8.2 or
// later, the host is skipped: a temporary key is never added where it
// might not expire.
func (e *Engine) StartGrant(ctx context.Context, req GrantRequest) (*Job, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	now := e.now()
	rec, err := NewGrantRecord(req, now)
	if err != nil {
		return nil, err
	}
	if len(req.HostIDs) == 0 {
		return nil, errors.New("no hosts selected")
	}
	selected, err := e.selectHosts(req.HostIDs)
	if err != nil {
		return nil, err
	}
	id, err := newJobID(now)
	if err != nil {
		return nil, err
	}
	job := &Job{
		ID:        id,
		CreatedAt: now.UTC(),
		Kind:      JobKindGrant,
		State:     JobRunning,
		Grant:     rec,
	}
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

// grantStep runs the grant state machine for host i of a grant job.
func (e *Engine) grantStep(ctx context.Context, r *run, conn Connector, i int) {
	r.mu.Lock()
	s := &grantStep{
		hostStep: hostStep{
			r:       r,
			i:       i,
			hostID:  r.job.Hosts[i].HostID,
			conn:    conn,
			timeout: e.hostTimeout(),
			now:     e.now,
		},
		grant: r.job.Grant.Clone(),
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

// grantStep is the state of one host of a grant job.
type grantStep struct {
	hostStep
	grant *GrantRecord
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// planGrant sorts the job's keys against the file f: the lines to append
// (keys not in the file), the keys already there with the requested
// options, and those there with other options.
func (s *grantStep) planGrant(f *authkeys.File) (add []string, present, different []string) {
	for _, k := range s.grant.Keys {
		idx := f.IndexOf(k.Fingerprint)
		if len(idx) == 0 {
			add = append(add, k.Line)
			continue
		}
		same := false
		for _, i := range idx {
			if f.Lines[i].Options == s.grant.Options {
				same = true
				break
			}
		}
		if same {
			present = append(present, k.Fingerprint)
		} else {
			different = append(different, k.Fingerprint)
		}
	}
	return add, present, different
}

// run grants the keys on one host:
//
//	edit := Connect(default)                 kept open until the end
//	read authorized_keys; symlink or missing → Unsupported
//	lines this job appended in an earlier run are still the file's last
//	    lines → go on to verify
//	plan: a key there with other options     → PresentDifferent
//	      every key there                    → AlreadyPresent
//	expiry wanted, not OpenSSH ≥ 8.2         → Skipped
//	back up once (BackupPath)                → BackedUp
//	record GrantLines and the file's hash    → Granting
//	append one line per missing key, write
//	    known not written → Failed
//	verify: a new connection with the key edit logged in with
//	    failure → through the still-open edit session, remove exactly
//	              the appended lines        → Failed
//	re-read: the new lines once each at the end, every other byte
//	    unchanged                            → Done; else Partial
//
// The job is saved before the write, so after an interruption the host is
// Granting and Resume looks at the file again. From the write on, the job's
// cancellation no longer stops the step. A write whose outcome is unknown
// is never reported as done or undone: the host stays Granting with the
// reason in Error.
func (s *grantStep) run(ctx context.Context) {
	if s.r.host(s.i).Error != "" {
		s.keep(nil)
	}

	edit, err := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{})
	if err != nil {
		s.stopUnchanged(ctx, err)
		return
	}
	defer edit.Close()
	version := edit.ServerVersion()
	if s.r.host(s.i).ServerVersion != version {
		if err := s.r.update(s.i, func(h *HostJob) { h.ServerVersion = version }); err != nil {
			s.keep(err)
			return
		}
	}

	data, info, err := s.read(ctx, edit)
	switch {
	case err != nil:
		s.stopUnchanged(ctx, err)
		return
	case info.IsSymlink:
		s.stopUnchanged(ctx, errSymlink)
		return
	case !info.Exists:
		s.stopUnchanged(ctx, errNoAuthorizedKeys)
		return
	}

	h := s.r.host(s.i)
	if s.mine(h) {
		// An earlier run recorded what it appends; find out whether the
		// file holds exactly that.
		if base, ok := authkeys.StripAppended(data, h.GrantLines, h.GrantNoFinalEOL); ok {
			s.verify(ctx, edit, base, data, false)
			return
		}
		if s.anyLinePresent(authkeys.Parse(data), h.GrantLines) {
			s.set(HostPartial, errors.New("the lines rossh added are in ~/.ssh/authorized_keys, but the file changed after they were added; check the file, then roll back this host if needed"))
			return
		}
		// The earlier write never landed (or was undone): start again.
		if err := s.r.update(s.i, func(h *HostJob) {
			h.GrantLines, h.GrantBaseSHA256, h.GrantNoFinalEOL = nil, "", false
			h.State = HostPending
			if h.BackupPath != "" {
				h.State = HostBackedUp
			}
		}); err != nil {
			s.keep(err)
			return
		}
	}

	f := authkeys.Parse(data)
	add, present, different := s.planGrant(f)
	switch {
	case len(different) > 0:
		s.finishUnchanged(HostPresentDifferent, present, fmt.Errorf("already in ~/.ssh/authorized_keys with other options (%s); rossh never changes an existing line, so nothing was changed. Remove that line first (or roll back the grant that added it) to grant with these options", strings.Join(different, ", ")))
		return
	case len(add) == 0:
		s.finishUnchanged(HostAlreadyPresent, present, nil)
		return
	case s.grant.Expires != "" && !SupportsExpiryTime(version):
		reason := errNoExpirySupport
		if version != "" {
			reason += fmt.Sprintf(" (the server reports %q; OpenSSH 8.2 or later is needed)", version)
		}
		s.finishUnchanged(HostSkipped, present, errors.New(reason))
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
			if !s.mine(*h) {
				h.State = HostBackedUp
			}
		}); err != nil {
			s.keep(err)
			return
		}
	}
	if ctx.Err() != nil {
		s.stopUnchanged(ctx, ctx.Err())
		return
	}

	// Record what is about to change before changing it.
	out := authkeys.Append(data, add)
	if err := s.r.update(s.i, func(h *HostJob) {
		h.GrantLines = add
		h.GrantPresent = present
		h.GrantNoFinalEOL = authkeys.NoFinalEOL(data)
		h.GrantBaseSHA256 = sha256Hex(data)
		h.State = HostGranting
		h.Error = ""
	}); err != nil {
		s.keep(err)
		return
	}

	// From the write on, verify or take the lines out again even if the
	// job is cancelled.
	dctx, cancel := s.detached(ctx)
	defer cancel()
	ctx = dctx
	unconfirmed := false
	if late, err := s.write(ctx, edit, out, info); err != nil {
		if late {
			switch replaced, known := s.settle(ctx, err); {
			case !known:
				unconfirmed = true
			case !replaced:
				s.notGranted(fmt.Errorf("add the lines: %w", err))
				return
			}
			// Otherwise it landed late.
		} else {
			again, ainfo, rerr := s.read(ctx, edit)
			switch _, ok := authkeys.StripAppended(again, add, authkeys.NoFinalEOL(data)); {
			case !conclusive(ainfo, rerr):
				unconfirmed = true
			case !ok && !s.anyLinePresent(authkeys.Parse(again), add):
				s.notGranted(fmt.Errorf("add the lines: %w", err))
				return
			}
			// Otherwise the write went through after all.
		}
	}
	s.verify(ctx, edit, data, out, unconfirmed)
}

// mine reports whether h records lines this job has appended, or may have.
func (s *grantStep) mine(h HostJob) bool {
	return len(h.GrantLines) > 0 && (h.State == HostGranting || h.State == HostPartial)
}

// anyLinePresent reports whether f holds any of raws, byte for byte.
func (s *grantStep) anyLinePresent(f *authkeys.File, raws []string) bool {
	for _, raw := range raws {
		if f.CountRaw(raw) > 0 {
			return true
		}
	}
	return false
}

// finishUnchanged ends the step for a host whose file was not changed in
// this run.
func (s *grantStep) finishUnchanged(state HostState, present []string, err error) {
	if s.mine(s.r.host(s.i)) {
		// The record of an earlier, unfinished write stays; it is not
		// "unchanged".
		s.keep(err)
		return
	}
	s.r.update(s.i, func(h *HostJob) {
		h.State = state
		h.Error = errText(err)
		h.GrantPresent = present
		h.GrantLines = nil
	})
}

// stopUnchanged ends the step after a failure that changed nothing in this
// run.
func (s *grantStep) stopUnchanged(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil:
		s.keep(interrupted(ctx.Err()))
	case s.mine(s.r.host(s.i)):
		s.keep(err)
	case isUnsupported(err) || errors.Is(err, errNoAuthorizedKeys):
		s.set(HostUnsupported, err)
	default:
		s.set(HostFailed, err)
	}
}

// notGranted records an append that is known not to have changed the file.
func (s *grantStep) notGranted(err error) {
	if isUnsupported(err) {
		s.set(HostUnsupported, err)
		return
	}
	s.set(HostFailed, fmt.Errorf("%w; nothing was changed", err))
}

// verify proves, on a brand-new connection, that the user can still log in,
// then checks the file: before is the file before the append and wrote the
// file rossh wrote. If the login fails, the appended lines are taken out
// again.
func (s *grantStep) verify(ctx context.Context, edit Session, before, wrote []byte, unconfirmed bool) {
	dctx, cancel := s.detached(ctx)
	defer cancel()
	ctx = dctx
	h := s.r.host(s.i)

	if err := s.verifyAccess(ctx, edit); err != nil {
		if unconfirmed {
			s.keep(fmt.Errorf("signing in again failed (%v), and whether the lines were added is unknown: the write did not finish in time; check the host, then retry or roll it back", err))
			return
		}
		s.undo(ctx, edit, before, wrote, err)
		return
	}
	if unconfirmed {
		s.keep(errors.New("you can still sign in, but whether the lines were added is unknown: the write did not finish in time or could not be confirmed; resume or retry this host"))
		return
	}

	cur, info, err := s.read(ctx, edit)
	if !conclusive(info, err) {
		s.keep(fmt.Errorf("you can still sign in, but re-reading ~/.ssh/authorized_keys to confirm the new lines failed (%s); resume or retry this host", inconclusive(info, err)))
		return
	}
	base, ok := authkeys.StripAppended(cur, h.GrantLines, h.GrantNoFinalEOL)
	f := authkeys.Parse(cur)
	switch {
	case !ok && !s.anyLinePresent(f, h.GrantLines):
		s.set(HostFailed, errors.New("the added lines are no longer in ~/.ssh/authorized_keys (file changed concurrently?); retry this host"))
	case !ok:
		s.set(HostPartial, errors.New("the lines were added and you can still sign in, but ~/.ssh/authorized_keys changed concurrently, so rossh cannot confirm that every other line is unchanged; check the file"))
	case h.GrantBaseSHA256 != "" && sha256Hex(base) != h.GrantBaseSHA256:
		s.set(HostPartial, errors.New("the lines were added and you can still sign in, but other lines of ~/.ssh/authorized_keys changed while rossh worked; check the file"))
	default:
		for _, raw := range h.GrantLines {
			if f.CountRaw(raw) != 1 {
				s.set(HostPartial, errors.New("the lines were added and you can still sign in, but a new line appears more than once in ~/.ssh/authorized_keys; check the file"))
				return
			}
		}
		s.set(HostDone, nil)
	}
}

// verifyAccess logs in on a brand-new connection with the key the editing
// session logged in with (or, if rossh cannot use that key on its own, with
// the user's usual keys) and makes a round trip.
func (s *grantStep) verifyAccess(ctx context.Context, edit Session) error {
	if signer := edit.AuthedSigner(); signer != nil && ssh.FingerprintSHA256(signer.PublicKey()) == edit.AuthedWith() {
		if err := s.r.e.verifyKey(ctx, s.conn, s.hostID, signer); err != nil {
			return fmt.Errorf("signing in again with the key rossh logged in with (%s) failed: %w", edit.AuthedWith(), err)
		}
		return nil
	}
	v, err := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{})
	if err != nil {
		return fmt.Errorf("signing in again failed: %w", err)
	}
	defer v.Close()
	c, cancel := s.opCtx(ctx)
	defer cancel()
	if err := v.Ping(c); err != nil {
		return fmt.Errorf("signing in again failed: %w", err)
	}
	return nil
}

// undo takes the appended lines out again after the user's own login
// failed. It uses the still-open edit session, which logged in before the
// lines were added, and falls back to a fresh login only if that session is
// unusable. Only rossh's exact append is undone: if the file changed in any
// other way, it is left alone. Unless the lines are confirmed gone, the
// host stays Granting with the error.
func (s *grantStep) undo(ctx context.Context, edit Session, before, wrote []byte, cause error) {
	h := s.r.host(s.i)
	gone := false
	undo := func(sess Session) error {
		cur, info, err := s.read(ctx, sess)
		switch {
		case err != nil:
			return err
		case !conclusive(info, nil):
			return errors.New(inconclusive(info, nil))
		}
		base, ok := authkeys.StripAppended(cur, h.GrantLines, h.GrantNoFinalEOL)
		if !ok {
			if !s.anyLinePresent(authkeys.Parse(cur), h.GrantLines) {
				gone = true
				return nil
			}
			return errors.New("~/.ssh/authorized_keys changed after the lines were added, so rossh left it alone")
		}
		if before != nil && wrote != nil && string(cur) == string(wrote) {
			base = before // exactly the file before the append
		}
		if inFlight, err := s.write(ctx, sess, base, info); err != nil {
			if inFlight {
				if replaced, known := s.settle(ctx, err); known && replaced {
					gone = true
					return nil
				}
				return err
			}
			if again, ainfo, rerr := s.read(ctx, sess); conclusive(ainfo, rerr) && !s.anyLinePresent(authkeys.Parse(again), h.GrantLines) {
				gone = true
				return nil
			}
			return err
		}
		gone = true
		return nil
	}

	err := undo(edit)
	if err != nil && !gone {
		edit.Close()
		sess, cerr := s.conn.Connect(ctx, s.hostID, sshclient.AuthMode{})
		if cerr != nil {
			err = errors.Join(err, cerr)
		} else {
			if uerr := undo(sess); uerr != nil {
				err = errors.Join(err, uerr)
			} else {
				err = nil
			}
			sess.Close()
		}
	}
	if err != nil || !gone {
		s.keep(fmt.Errorf("%v, and the added lines could not be taken out again (%v); check the host, then retry or roll it back", cause, err))
		return
	}
	s.set(HostFailed, fmt.Errorf("%w; the added lines were removed again", cause))
}

// grantRollbackable reports why host h of a grant job cannot be rolled back,
// or nil.
func grantRollbackable(h HostJob) error {
	switch {
	case h.State == HostRolledBack:
		return fmt.Errorf("%s is already rolled back", h.Alias)
	case h.State == HostAlreadyPresent || h.State == HostPresentDifferent:
		return fmt.Errorf("the key was already on %s before this grant, so rossh leaves it there", h.Alias)
	case len(h.GrantLines) == 0 || (h.State != HostDone && h.State != HostPartial && h.State != HostGranting):
		return fmt.Errorf("nothing was added to %s, so there is nothing to roll back", h.Alias)
	}
	return nil
}

// rollbackGrant rolls back one host of a grant job: exactly the lines rossh
// added are removed.
func (e *Engine) rollbackGrant(ctx context.Context, job *Job, hostID string) error {
	if job.State != JobRunning && job.State != JobCompleted {
		return fmt.Errorf("job %s is %s; its hosts cannot be rolled back", job.ID, job.State)
	}
	i := job.hostIndex(hostID)
	if i < 0 {
		return fmt.Errorf("host %q is not part of job %s", hostID, job.ID)
	}
	if err := grantRollbackable(job.Hosts[i]); err != nil {
		return err
	}
	return e.rollbackGrantHost(ctx, &run{e: e, job: job}, i)
}

// rollbackGrantHost removes the lines rossh added to host i. If the file
// still ends with exactly those lines, the file before the grant is
// written back byte for byte. Otherwise each added line is found by its key
// and options: a key that is gone is left gone, and a key whose line was
// changed since (other options, or more than one line) makes the host
// refuse, with nothing changed.
//
// A granted key may be one the user holds, and since the grant other keys
// may have been removed, so taking it out can lock the user out. The same
// guards as a removal apply: the key the editing session logged in with
// must stay (see accessSigner), or else another key the user holds must be
// proven to log in before anything changes. After the write, a brand-new
// connection with a key that is not being removed must log in; if it does
// not, the lines are put back and the host is not rolled back.
func (e *Engine) rollbackGrantHost(ctx context.Context, r *run, i int) error {
	h := r.host(i)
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
	before := f.Bytes()

	type added struct {
		fp, options string
	}
	var lines []added
	for _, raw := range h.GrantLines {
		rl := authkeys.Parse([]byte(raw)).Lines
		if len(rl) != 1 || !rl[0].IsKey {
			return fail(errors.New("the job's record of an added line cannot be read"))
		}
		lines = append(lines, added{fp: rl[0].Fingerprint, options: rl[0].Options})
	}
	gone := func(g *authkeys.File) bool {
		for _, l := range lines {
			for _, j := range g.IndexOf(l.fp) {
				if g.Lines[j].Options == l.options {
					return false
				}
			}
		}
		return true
	}

	// Work out what goes: the lines' indices in f, and the file without them.
	var drop []int
	var out *authkeys.File
	if base, ok := authkeys.StripAppended(before, h.GrantLines, h.GrantNoFinalEOL); ok {
		out = authkeys.Parse(base)
		for j := len(f.Lines) - len(h.GrantLines); j < len(f.Lines); j++ {
			drop = append(drop, j)
		}
	} else {
		var conflicts []string
		for _, l := range lines {
			idx := f.IndexOf(l.fp)
			switch {
			case len(idx) == 0:
				// Already gone.
			case len(idx) > 1:
				conflicts = append(conflicts, fmt.Sprintf("%s is on %d lines now, so rossh cannot tell which one it added", l.fp, len(idx)))
			case f.Lines[idx[0]].Options != l.options:
				conflicts = append(conflicts, fmt.Sprintf("the line of %s was changed since rossh added it (its options are now %q)", l.fp, f.Lines[idx[0]].Options))
			default:
				drop = append(drop, idx[0])
			}
		}
		if len(conflicts) > 0 {
			return fail(fmt.Errorf("%s; nothing was changed. Edit ~/.ssh/authorized_keys by hand if the key must go", strings.Join(conflicts, "; ")))
		}
		if len(drop) > 0 {
			sort.Ints(drop)
			out = authkeys.Parse(before)
			trailing := drop[0] == len(f.Lines)-len(drop)
			out.RemoveAt(drop)
			if trailing && h.GrantNoFinalEOL && len(out.Lines) > 0 {
				out.TrailingEOL = false
			}
		}
	}
	if out == nil {
		// Nothing of this grant is left in the file.
		return r.update(i, func(hj *HostJob) { hj.State, hj.Error = HostRolledBack, "" })
	}
	removed := map[string]bool{}
	var removedRaws []string
	for _, j := range drop {
		removed[f.Lines[j].Fingerprint] = true
		removedRaws = append(removedRaws, f.Lines[j].Raw)
	}

	// Lockout guard: prove, before changing anything, which key will show
	// that the user keeps access.
	proof, gerr := accessSigner(edit, out, removed)
	if gerr != nil {
		alt, aerr := e.loginWithout(ctx, h.HostID, removed)
		if aerr != nil {
			return fail(fmt.Errorf("%v, and no other key you hold could sign in to the host (%v); nothing was changed. Make sure another key you hold works there first", gerr, aerr))
		}
		proof = alt // may be nil: the proof then logs in with the usual keys, without the removed ones
	}

	if err := ed.write(out, info, gone); err != nil {
		return fail(fmt.Errorf("remove the added lines: %w", err))
	}
	wrote := out.Bytes()

	// From the write on, prove access or put the lines back even if the
	// rollback is cancelled.
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recoveryFactor*e.hostTimeout())
	defer cancel()
	var verr error
	if proof != nil {
		verr = e.verifyKey(dctx, e.Connector, h.HostID, proof)
	} else {
		_, verr = e.loginWithout(dctx, h.HostID, removed)
	}
	if verr == nil {
		return r.update(i, func(hj *HostJob) { hj.State, hj.Error = HostRolledBack, "" })
	}
	cause := fmt.Errorf("signing in again without the removed lines failed (%v)", verr)
	if rerr := e.putGrantLinesBack(dctx, edit, h.HostID, before, wrote, removedRaws, drop, removed); rerr != nil {
		// The lines may be missing: the host is unfinished, and running
		// the grant again adds them back.
		r.update(i, func(hj *HostJob) {
			hj.State = HostGranting
			hj.Error = fmt.Sprintf("roll back %s: %v, and the lines could not be put back (%v); retry this host to add them again", h.Alias, cause, rerr)
		})
		return fmt.Errorf("roll back %s: %v, and the lines could not be put back: %w", h.Alias, cause, rerr)
	}
	return fail(fmt.Errorf("%v; the lines were put back, so the host was not rolled back", cause))
}

// loginWithout logs in to hostID on a brand-new connection with the user's
// usual keys except those in removed, makes a round trip and returns the
// signer that logged in (nil if it cannot be used on its own).
func (e *Engine) loginWithout(ctx context.Context, hostID string, removed map[string]bool) (ssh.Signer, error) {
	var exclude []string
	for fp := range removed {
		exclude = append(exclude, fp)
	}
	sort.Strings(exclude)
	v, err := e.Connector.Connect(ctx, hostID, sshclient.AuthMode{Exclude: exclude})
	if err != nil {
		return nil, err
	}
	defer v.Close()
	if removed[v.AuthedWith()] {
		return nil, fmt.Errorf("the login was authenticated by %s, which is being removed", v.AuthedWith())
	}
	c, cancel := context.WithTimeout(ctx, e.hostTimeout())
	defer cancel()
	if err := v.Ping(c); err != nil {
		return nil, err
	}
	if s := v.AuthedSigner(); s != nil && ssh.FingerprintSHA256(s.PublicKey()) == v.AuthedWith() && v.AuthedWith() != "" {
		return s, nil
	}
	return nil, nil
}

// putGrantLinesBack restores the lines a grant rollback removed after the
// access proof failed: the file before the rollback if nothing else changed
// since, otherwise each line at its old position. It uses the still-open
// edit session and falls back to a fresh login. It returns nil only when
// every removed key is known to be back.
func (e *Engine) putGrantLinesBack(ctx context.Context, edit Session, hostID string, before, wrote []byte, raws []string, idx []int, removed map[string]bool) error {
	back := func(g *authkeys.File) bool {
		for fp := range removed {
			if len(g.IndexOf(fp)) == 0 {
				return false
			}
		}
		return true
	}
	restore := func(sess Session) error {
		ed := &editor{e: e, ctx: ctx, sess: sess}
		cur, info, err := ed.read()
		if err != nil {
			return err
		}
		if back(cur) {
			return nil
		}
		out := authkeys.Parse(before)
		if !bytes.Equal(cur.Bytes(), wrote) {
			// Put back only the lines whose key is missing, where they were.
			var missRaws []string
			var missIdx []int
			for k, raw := range raws {
				if rl := authkeys.Parse([]byte(raw)).Lines; len(rl) == 1 && len(cur.IndexOf(rl[0].Fingerprint)) == 0 {
					missRaws, missIdx = append(missRaws, raw), append(missIdx, idx[k])
				}
			}
			out = cur
			out.ReinsertAt(missRaws, missIdx)
		}
		if err := ed.write(out, info, back); err != nil {
			return err
		}
		again, _, err := ed.read()
		switch {
		case err != nil:
			return fmt.Errorf("re-reading ~/.ssh/authorized_keys to confirm failed: %w", err)
		case !back(again):
			return errors.New("the lines are still missing after writing them back")
		}
		return nil
	}
	err := restore(edit)
	if err == nil {
		return nil
	}
	sess, cerr := e.Connector.Connect(ctx, hostID, sshclient.AuthMode{})
	if cerr != nil {
		return errors.Join(err, cerr)
	}
	defer sess.Close()
	if rerr := restore(sess); rerr != nil {
		return errors.Join(err, rerr)
	}
	return nil
}

// revertGrant rolls back every host of a grant job that rossh added lines
// to, and marks the job reverted once all succeeded. Hosts where the keys
// were already present are left alone.
func (e *Engine) revertGrant(ctx context.Context, job *Job) error {
	if job.State != JobRunning && job.State != JobCompleted {
		return fmt.Errorf("job %s is %s and cannot be reverted", job.ID, job.State)
	}
	r := &run{e: e, job: job}
	var idx []int
	for i, h := range job.Hosts {
		if grantRollbackable(h) == nil {
			idx = append(idx, i)
		}
	}
	var mu sync.Mutex
	var errs []error
	e.forEach(ctx, idx, func(i int) {
		if err := e.rollbackGrantHost(ctx, r, i); err != nil {
			mu.Lock()
			errs = append(errs, err)
			mu.Unlock()
		}
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(errs) > 0 {
		return fmt.Errorf("the job was not reverted, because some hosts could not be rolled back: %w", errors.Join(errs...))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	job.State = JobReverted
	return r.saveLocked()
}
