package rotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/gitprov"
)

// AccountStep runs the state machine of one account target of a rotation,
// or its rollback. Engine uses it for the accounts of its jobs; the demo
// backend drives it with its own providers.
//
// Every step looks at the account's key list as it is now, so running it
// again after an interruption continues where the account is. The record
// is saved after every state change, and what is about to be written (the
// new key's title) is saved before the write.
type AccountStep struct {
	// Client is the account's API.
	Client *AccountClient
	// Signer is the staged new key. A Git account verifies the new key
	// with an SSH login that offers only this key: never the agent or any
	// other key.
	Signer ssh.Signer
	// OldFingerprint and NewFingerprint are the rotation's keys, and
	// NewPublicKey the new key in authorized_keys form.
	OldFingerprint string
	NewFingerprint string
	NewPublicKey   string
	// Live is the Live guard of gitprov.RemoveKey: whether a fingerprint
	// is a private key in ~/.ssh now. Only the rotation's own two keys
	// pass it, each only where the rotation removes it (see
	// gitprov.RemoveRequest).
	Live func(fingerprint string) (path string, live bool, err error)
	// Now returns the current time (time.Now if nil).
	Now func() time.Time
	// VerifyDelays are the waits between verification attempts of a Git
	// account (nil: gitprov.DefaultVerifyDelays).
	VerifyDelays []time.Duration
	// Get returns the account's record; Update changes it, saves the job
	// and reports the change. An Update error means the change is not
	// saved.
	Get    func() AccountJob
	Update func(func(*AccountJob)) error
}

func (s *AccountStep) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *AccountStep) redact(err error) string {
	if err == nil {
		return ""
	}
	return s.Client.redact(err.Error())
}

// set records a new state and error.
func (s *AccountStep) set(state HostState, err error) error {
	return s.Update(func(a *AccountJob) {
		a.State = state
		a.Error = s.redact(err)
	})
}

// keep records err but leaves the state as it is: the step was interrupted
// or its outcome is not known, and Resume or Retry looks again.
func (s *AccountStep) keep(err error) {
	s.Update(func(a *AccountJob) { a.Error = s.redact(err) })
}

// Stop ends the step after a failure that changed nothing in this run, such
// as an account whose API cannot be opened: the account is failed, unless
// it was already changed (the error is recorded and the state kept) or ctx
// was cancelled (it is interrupted, for Resume).
func (s *AccountStep) Stop(ctx context.Context, err error) { s.stopUnchanged(ctx, err) }

// stopUnchanged ends the step after a failure that changed nothing in this
// run.
func (s *AccountStep) stopUnchanged(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil:
		s.keep(interrupted(ctx.Err()))
	case s.Get().State.touched():
		s.keep(err)
	default:
		s.set(HostFailed, err)
	}
}

// Run runs the account's step once: for a Git account, add the new key,
// verify it and remove the old key (see runGit); for a cloud account,
// replace the key in its key list (see runCloud).
func (s *AccountStep) Run(ctx context.Context) {
	if s.Get().Error != "" {
		s.keep(nil)
	}
	switch {
	case s.Client == nil:
		s.stopUnchanged(ctx, errors.New("rossh cannot reach this account"))
	case s.Client.Cloud != nil:
		s.runCloud(ctx)
	case s.Client.Git != nil:
		s.runGit(ctx)
	default:
		s.stopUnchanged(ctx, errors.New("rossh cannot reach this account"))
	}
}

// split returns the entries of the old and the new key.
func split(ks []gitprov.Key, oldFP, newFP string) (olds, news []gitprov.Key) {
	for _, k := range ks {
		switch k.Fingerprint {
		case oldFP:
			olds = append(olds, k)
		case newFP:
			news = append(news, k)
		}
	}
	return olds, news
}

// runGit runs the verify-before-delete state machine on a Git account:
//
//	list the keys; neither key there → Unsupported (or, once touched, kept)
//	if the new key is absent: record its title, add it   → NewAdded
//	    a failed add is looked up again; absent → Failed (old untouched)
//	verify: an SSH login to the provider with only the staged new key
//	    failure → remove the new key again               → Failed
//	                                                     → Verified
//	remove every old entry through gitprov.RemoveKey's guards
//	    failure → Partial (both keys present)
//	                                                     → Done
//
// Each run lists the keys again, so it continues where the account is.
func (s *AccountStep) runGit(ctx context.Context) {
	p := s.Client.Git
	ks, err := p.ListKeys(ctx)
	if err != nil {
		s.stopUnchanged(ctx, fmt.Errorf("list the account's keys: %w", err))
		return
	}
	olds, news := split(ks, s.OldFingerprint, s.NewFingerprint)
	a := s.Get()
	if len(olds) == 0 && len(news) == 0 {
		if a.State.touched() {
			s.keep(errors.New("neither the old nor the new key is on the account any more"))
			return
		}
		s.set(HostUnsupported, errAccountOldKeyMissing)
		return
	}

	if len(news) == 0 {
		if ctx.Err() != nil {
			s.stopUnchanged(ctx, ctx.Err())
			return
		}
		title := a.NewTitle
		if title == "" {
			title = gitprov.NewTitle(olds[0].Title, s.now())
		}
		// Record what is about to be added before adding it.
		if err := s.Update(func(a *AccountJob) { a.NewTitle = title }); err != nil {
			s.keep(err)
			return
		}
		k, err := p.AddKey(ctx, title, s.NewPublicKey)
		if err != nil {
			if ctx.Err() != nil {
				s.keep(fmt.Errorf("add the new key: %w; resume the job to check whether it was added", err))
				return
			}
			// The outcome of a failed add is unknown: look again.
			again, lerr := p.ListKeys(ctx)
			if lerr != nil {
				s.keep(fmt.Errorf("add the new key: %v; whether it was added is unknown (%v)", err, lerr))
				return
			}
			_, news = split(again, s.OldFingerprint, s.NewFingerprint)
			if len(news) == 0 {
				s.stopUnchanged(ctx, fmt.Errorf("add the new key: %w; the old key was kept", err))
				return
			}
			// The add went through after all.
		} else {
			news = []gitprov.Key{k}
		}
	}
	if err := s.Update(func(a *AccountJob) {
		a.State = HostNewAdded
		a.NewKeyID = news[0].ID
		if news[0].Title != "" {
			a.NewTitle = news[0].Title
		}
	}); err != nil {
		s.keep(err)
		return
	}

	if len(olds) > 0 || !a.Verified {
		if ctx.Err() != nil {
			s.keep(interrupted(ctx.Err()))
			return
		}
		if err := s.verifyGit(ctx); err != nil {
			if ctx.Err() != nil {
				s.keep(interrupted(ctx.Err()))
				return
			}
			failed := fmt.Errorf("verification with the new key failed: %w", err)
			if len(olds) == 0 {
				// Never remove what may be the account's only key.
				s.keep(fmt.Errorf("%w; the old key is no longer on the account, so the new key was left in place", failed))
				return
			}
			s.undoAdd(ctx, failed)
			return
		}
		if err := s.Update(func(a *AccountJob) {
			a.State, a.Verified, a.Error = HostVerified, true, ""
		}); err != nil {
			s.keep(err)
			return
		}
	}

	if len(olds) == 0 {
		s.set(HostDone, nil)
		return
	}
	if ctx.Err() != nil {
		s.keep(interrupted(ctx.Err()))
		return
	}
	var problems []string
	for _, k := range olds {
		rem, err := gitprov.RemoveKey(ctx, p, gitprov.RemoveRequest{
			KeyID:       k.ID,
			Fingerprint: s.OldFingerprint,
			Live:        s.Live,
			ReplacedKey: s.OldFingerprint,
		})
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		s.Update(func(a *AccountJob) {
			if !slices.Contains(a.RemovedKeyIDs, rem.KeyID) {
				a.RemovedKeyIDs = append(a.RemovedKeyIDs, rem.KeyID)
			}
		})
	}
	if ctx.Err() != nil && len(problems) > 0 {
		s.keep(interrupted(ctx.Err()))
		return
	}
	if len(problems) > 0 {
		s.set(HostPartial, fmt.Errorf("the new key works, but the old key was kept: %s; retry, or remove it on %s yourself", strings.Join(problems, "; "), s.Client.Account.Provider.Label()))
		return
	}
	s.set(HostDone, nil)
}

// verifyGit logs in to the provider's SSH endpoint with only the staged
// new key.
func (s *AccountStep) verifyGit(ctx context.Context) error {
	switch {
	case s.Signer == nil:
		return errors.New("the new key is not loaded")
	case ssh.FingerprintSHA256(s.Signer.PublicKey()) != s.NewFingerprint:
		return errors.New("the loaded key is not the new key of this rotation")
	case s.Client.Verifier == nil:
		return errors.New("rossh cannot verify keys on this account")
	}
	return gitprov.Verify(ctx, s.Client.Verifier, s.Client.Git.SSHEndpoint(), s.Signer, s.VerifyDelays)
}

// undoAdd removes the new key after its verification failed. The old key
// was never touched.
func (s *AccountStep) undoAdd(ctx context.Context, failed error) {
	if err := s.removeNew(ctx); err != nil {
		s.keep(fmt.Errorf("%w; the new key could not be removed again: %v", failed, err))
		return
	}
	s.set(HostFailed, fmt.Errorf("%w; the new key was removed again and the old key kept", failed))
}

// removeNew removes every entry of the rotation's new key from a Git
// account, through gitprov.RemoveKey's guards with the one exception for
// the rotation's own new key.
func (s *AccountStep) removeNew(ctx context.Context) error {
	ks, err := s.Client.Git.ListKeys(ctx)
	if err != nil {
		return err
	}
	_, news := split(ks, s.OldFingerprint, s.NewFingerprint)
	var errs []error
	for _, k := range news {
		if _, err := gitprov.RemoveKey(ctx, s.Client.Git, gitprov.RemoveRequest{
			KeyID:       k.ID,
			Fingerprint: s.NewFingerprint,
			Live:        s.Live,
			OwnNewKey:   s.NewFingerprint,
		}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// runCloud replaces the old key in a cloud account's key list with
// cloud.Replace (AWS: per region, delete then import under the same name;
// DigitalOcean: add under the same name, then delete; Hetzner: add under a
// dated name, then delete), recording every step in the account's record.
// A write whose outcome is unknown is never recorded as done: cloud.Replace
// lists the keys again on the next run and continues from what it finds,
// with this record as its Previous.
func (s *AccountStep) runCloud(ctx context.Context) {
	a := s.Get()
	rec, err := cloud.Replace(ctx, s.Client.Cloud, cloud.ReplaceRequest{
		Account:        s.Client.Account,
		Previous:       a.Cloud,
		OldFingerprint: s.OldFingerprint,
		NewPublicKey:   s.NewPublicKey,
		Now:            s.Now,
		Record: func(rep cloud.Replacement) error {
			rep = redactReplacement(rep, s.Client.redact)
			return s.Update(func(a *AccountJob) {
				a.Cloud = &rep
				a.State, a.Error = cloudState(rep)
			})
		},
	})
	switch {
	case err != nil:
		s.keep(err)
	case ctx.Err() != nil && rec.State != cloud.ReplaceDone:
		// Not a verdict on the account: look again on Resume.
		state := HostNewAdded
		if !cloudChanged(rec) {
			state = HostPending
		}
		s.Update(func(a *AccountJob) {
			a.State, a.Error = state, interrupted(ctx.Err()).Error()
		})
	}
}

// cloudState maps a cloud replacement onto the account states.
func cloudState(r cloud.Replacement) (HostState, string) {
	switch r.State {
	case cloud.ReplaceDone:
		return HostDone, ""
	case cloud.ReplacePartial:
		return HostPartial, r.Error
	case cloud.ReplaceFailed:
		return HostFailed, r.Error
	case cloud.ReplaceNotFound:
		return HostUnsupported, errAccountOldKeyMissing.Error()
	}
	return HostNewAdded, "" // adding or removing: in progress
}

// cloudChanged reports whether a replacement changed anything.
func cloudChanged(r cloud.Replacement) bool {
	for _, c := range r.Changes {
		if c.Removed || c.NewKeyID != "" {
			return true
		}
	}
	return false
}

// redactReplacement clears credentials from every message of rec.
func redactReplacement(rec cloud.Replacement, redact func(string) string) cloud.Replacement {
	rec = rec.Clone()
	rec.Error = redact(rec.Error)
	for i := range rec.Changes {
		rec.Changes[i].Error = redact(rec.Changes[i].Error)
	}
	return rec
}

// Rollback puts the old key back on the account (adding it again under its
// old title or name if it is missing) and removes the rotation's new key.
// With keepNew (a rollback after the rotation was finished), a new key that
// is known to work is kept, so the account holds both keys (KeptNewKey).
// Every step looks at the key list as it is now, so calling it again
// finishes an interrupted rollback. Failures are recorded and returned.
func (s *AccountStep) Rollback(ctx context.Context, keepNew bool) error {
	a := s.Get()
	fail := func(err error) error {
		err = fmt.Errorf("roll back %s: %s", a.Name, s.redact(err))
		s.Update(func(aj *AccountJob) { aj.Error = err.Error() })
		return err
	}
	if a.OldPublicKey == "" {
		return fail(errors.New("the job has no record of the old public key"))
	}
	var kept bool
	var err error
	switch {
	case s.Client == nil:
		err = errors.New("rossh cannot reach this account")
	case s.Client.Cloud != nil:
		kept, err = s.rollbackCloud(ctx, a, keepNew)
	case s.Client.Git != nil:
		kept, err = s.rollbackGit(ctx, a, keepNew)
	default:
		err = errors.New("rossh cannot reach this account")
	}
	if err != nil {
		return fail(err)
	}
	return s.Update(func(aj *AccountJob) {
		aj.State, aj.Error, aj.KeptNewKey = HostRolledBack, "", kept
	})
}

// rollbackGit rolls a Git account back.
func (s *AccountStep) rollbackGit(ctx context.Context, a AccountJob, keepNew bool) (kept bool, err error) {
	p := s.Client.Git
	ks, err := p.ListKeys(ctx)
	if err != nil {
		return false, fmt.Errorf("list the account's keys: %w", err)
	}
	olds, news := split(ks, s.OldFingerprint, s.NewFingerprint)
	if len(olds) == 0 {
		title := a.oldName("")
		if title == "" {
			title = "rossh restored key"
		}
		if _, err := p.AddKey(ctx, title, a.OldPublicKey); err != nil {
			again, lerr := p.ListKeys(ctx)
			if lerr != nil {
				return false, fmt.Errorf("put the old key back: %v (%v)", err, lerr)
			}
			if o, _ := split(again, s.OldFingerprint, s.NewFingerprint); len(o) == 0 {
				return false, fmt.Errorf("put the old key back: %w; the new key was kept", err)
			}
		}
	}
	// The old key must be listed before the new key goes.
	ks, err = p.ListKeys(ctx)
	if err != nil {
		return false, fmt.Errorf("the old key was put back, but the keys could not be listed again, so the new key was kept: %w", err)
	}
	olds, news = split(ks, s.OldFingerprint, s.NewFingerprint)
	if len(olds) == 0 {
		return false, errors.New("the old key is not on the account, so the new key was kept")
	}
	if len(news) == 0 {
		return false, nil
	}
	if keepNew && a.Verified {
		return true, nil
	}
	if err := s.removeNew(ctx); err != nil {
		return false, fmt.Errorf("the old key is back, but the new key was not removed: %w", err)
	}
	return false, nil
}

// cloudSlot is what a key list holds in one AWS region ("" for the whole
// account on other providers).
type cloudSlot struct {
	old, new []cloud.Key
	all      []cloud.Key
}

func (c *cloudSlot) named(name string) *cloud.Key {
	for i, k := range c.all {
		if k.Name == name {
			return &c.all[i]
		}
	}
	return nil
}

func (s *AccountStep) cloudSlots(ctx context.Context) (map[string]*cloudSlot, error) {
	ks, err := s.Client.Cloud.ListKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the account's keys: %w", err)
	}
	slots := map[string]*cloudSlot{}
	for _, k := range ks {
		sl := slots[k.Region]
		if sl == nil {
			sl = &cloudSlot{}
			slots[k.Region] = sl
		}
		sl.all = append(sl.all, k)
		switch k.Fingerprint {
		case s.OldFingerprint:
			sl.old = append(sl.old, k)
		case s.NewFingerprint:
			sl.new = append(sl.new, k)
		}
	}
	return slots, nil
}

// restoredName is the name of an old key added again next to a new key
// that holds its name (AWS and Hetzner names are unique).
func restoredName(old string) string {
	if r := []rune(old); len(r) > 200 {
		old = string(r[:200])
	}
	if old == "" {
		return "rossh restored key"
	}
	return old + " (restored by rossh)"
}

// rollbackCloud rolls a cloud account back: in every region (AWS) that held
// the old key when the rotation started, the old key is imported again
// under its name if it is missing (on AWS, a new key pair holding that name
// is deleted first, unless it is kept), then the new key is removed
// everywhere unless keepNew.
func (s *AccountStep) rollbackCloud(ctx context.Context, a AccountJob, keepNew bool) (kept bool, err error) {
	p := s.Client.Cloud
	slots, err := s.cloudSlots(ctx)
	if err != nil {
		return false, err
	}
	uniqueNames := s.Client.Account.Provider != accounts.DigitalOcean
	var regions []string
	for _, k := range a.OldKeys {
		if !slices.Contains(regions, k.Region) {
			regions = append(regions, k.Region)
		}
	}
	for _, region := range regions {
		sl := slots[region]
		if sl == nil {
			sl = &cloudSlot{}
			slots[region] = sl
		}
		if len(sl.old) > 0 {
			continue
		}
		name := a.oldName(region)
		if k := sl.named(name); k != nil && uniqueNames {
			if k.Fingerprint == s.NewFingerprint && !keepNew {
				// The new key pair holds the name (AWS): make room.
				if err := p.DeleteKey(ctx, *k); err != nil && !cloud.IsNotFound(err) {
					return false, fmt.Errorf("remove the new key%s: %w", inRegion(region), err)
				}
			} else {
				name = restoredName(name)
			}
		}
		if _, err := p.ImportKey(ctx, region, name, a.OldPublicKey); err != nil {
			return false, fmt.Errorf("put the old key back%s: %w; the new key was kept", inRegion(region), err)
		}
	}

	// The old key must be listed again before the new key goes.
	slots, err = s.cloudSlots(ctx)
	if err != nil {
		return false, fmt.Errorf("the old key was put back, but the keys could not be listed again, so the new key was kept: %w", err)
	}
	for _, region := range regions {
		if sl := slots[region]; sl == nil || len(sl.old) == 0 {
			return false, fmt.Errorf("the old key is not in the key list%s, so the new key was kept", inRegion(region))
		}
	}
	for region, sl := range slots {
		if len(sl.new) == 0 {
			continue
		}
		if keepNew {
			kept = true
			continue
		}
		for _, k := range sl.new {
			if err := p.DeleteKey(ctx, k); err != nil && !cloud.IsNotFound(err) {
				return false, fmt.Errorf("the old key is back, but the new key was not removed%s: %w", inRegion(region), err)
			}
		}
	}
	return kept, nil
}

func inRegion(region string) string {
	if region == "" {
		return ""
	}
	return " in " + region
}
