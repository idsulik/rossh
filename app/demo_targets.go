package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
)

// Demo accounts as rotation targets. The demo runs the engine's own
// account state machine (rotation.AccountStep) and rollback over its
// fictional providers, so an account goes through the same states as in a
// real run: "Personal GitHub" holds id_rsa and goes to done; "Acme GitLab"
// rejects its first verification, so it ends failed with the new key
// removed again, and a retry succeeds.

// demoAccounts is the demo's accounts as a rotation.AccountBackend.
type demoAccounts struct{ d *demoBackend }

func (b demoAccounts) List() ([]accounts.Account, error) {
	b.d.mu.Lock()
	defer b.d.mu.Unlock()
	out := make([]accounts.Account, 0, len(b.d.accounts))
	for _, a := range b.d.accounts {
		out = append(out, a.acc)
	}
	return out, nil
}

func (b demoAccounts) Open(_ context.Context, id string) (*rotation.AccountClient, error) {
	b.d.mu.Lock()
	a, err := b.d.accountLocked(id)
	if err != nil {
		b.d.mu.Unlock()
		return nil, err
	}
	acc, token := a.acc, a.token
	b.d.mu.Unlock()
	if acc.Provider.IsCloud() {
		if token == secrets.LocationNone {
			return nil, fmt.Errorf("no credentials are stored for %s; enter them in Settings › Accounts", acc.Label())
		}
		return &rotation.AccountClient{Account: acc, Cloud: &demoCloudProvider{d: b.d, id: id}}, nil
	}
	p, err := b.d.demoProvider(id)
	if err != nil {
		return nil, err
	}
	return &rotation.AccountClient{Account: acc, Git: p, Verifier: &demoVerifier{d: b.d, id: id}}, nil
}

// demoLive is the Live guard over the demo's local and staged keys.
func (d *demoBackend) demoLive(fp string) (string, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, k := range d.liveKeysLocked() {
		if k.Fingerprint == fp {
			return k.PrivatePath, true, nil
		}
	}
	return "", false, nil
}

// prepareDemoAccounts checks the accounts of a rotation request as Start
// does.
func (d *demoBackend) prepareDemoAccounts(ctx context.Context, ids []string, oldFP string, now time.Time) ([]rotation.AccountJob, error) {
	return rotation.PrepareAccounts(ctx, demoAccounts{d}, ids, oldFP, now)
}

// accountStep returns the step of account target i of a job.
func (d *demoBackend) accountStep(ctx context.Context, jobID string, i int) (*rotation.AccountStep, error) {
	d.mu.Lock()
	j, ok := d.jobs[jobID]
	if !ok || i >= len(j.Accounts) {
		d.mu.Unlock()
		return nil, fmt.Errorf("job %s has no account %d", jobID, i)
	}
	id := j.Accounts[i].AccountID
	oldFP, newFP, newLine := j.OldKey.Fingerprint, j.NewFingerprint, j.NewAuthorizedLine
	d.mu.Unlock()
	s := &rotation.AccountStep{
		OldFingerprint: oldFP,
		NewFingerprint: newFP,
		NewPublicKey:   newLine,
		Live:           d.demoLive,
		Now:            time.Now,
		VerifyDelays:   []time.Duration{},
		Get: func() rotation.AccountJob {
			d.mu.Lock()
			defer d.mu.Unlock()
			return j.Accounts[i].Clone()
		},
		Update: func(f func(*rotation.AccountJob)) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			f(&j.Accounts[i])
			j.Accounts[i].UpdatedAt = time.Now().UTC()
			d.emitJobLocked(j)
			return nil
		},
	}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(newLine)); err == nil {
		s.Signer = demoSigner{pub}
	}
	c, err := demoAccounts{d}.Open(ctx, id)
	s.Client = c
	return s, err
}

// runAccounts runs the account targets at idx one after another, as the
// engine does after the hosts.
func (d *demoBackend) runAccounts(ctx context.Context, jobID string, idx []int) {
	for _, i := range idx {
		if ctx.Err() != nil {
			return // not started; Resume runs it
		}
		s, err := d.accountStep(ctx, jobID, i)
		if s == nil {
			continue
		}
		if err != nil {
			s.Stop(ctx, err)
			continue
		}
		s.Run(ctx)
	}
}

func (d *demoBackend) retryTargets(ctx context.Context, jobID string, hostIDs, accountIDs []string) error {
	if len(hostIDs) == 0 && len(accountIDs) == 0 {
		return errors.New("no hosts or accounts selected")
	}
	return d.rerun(ctx, jobID, func(j *rotation.Job) ([]int, []int, error) {
		hosts, err := demoRetryHosts(j, hostIDs)
		if err != nil {
			return nil, nil, err
		}
		var accs []int
		for _, id := range accountIDs {
			i := j.AccountIndex(id)
			switch {
			case i < 0:
				return nil, nil, fmt.Errorf("account %q is not part of job %s", id, j.ID)
			case j.Accounts[i].State == rotation.HostRolledBack:
				return nil, nil, fmt.Errorf("account %s was rolled back and cannot be retried", j.Accounts[i].Name)
			case j.Accounts[i].State == rotation.HostDone || slices.Contains(accs, i):
				continue
			}
			accs = append(accs, i)
		}
		return hosts, accs, nil
	})
}

func (d *demoBackend) rollbackAccount(ctx context.Context, jobID, accountID string) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	i := j.AccountIndex(accountID)
	err = func() error {
		switch {
		case !j.IsRotate():
			return fmt.Errorf("%w: job %s is a %s job and has no accounts", rotation.ErrNotApplicable, j.ID, j.Kind)
		case j.State != rotation.JobAwaitingFinalize && j.State != rotation.JobFinalized:
			return fmt.Errorf("job %s is %s; its accounts cannot be rolled back", j.ID, j.State)
		case i < 0:
			return fmt.Errorf("account %q is not part of job %s", accountID, j.ID)
		case j.Accounts[i].State == rotation.HostRolledBack:
			return fmt.Errorf("%s is already rolled back", j.Accounts[i].Name)
		case !j.Accounts[i].NeedsRevert():
			return fmt.Errorf("%s was never changed, so there is nothing to roll back", j.Accounts[i].Name)
		}
		return nil
	}()
	keepNew := j.State == rotation.JobFinalized
	d.mu.Unlock()
	if err != nil {
		return err
	}
	return d.rollbackDemoAccount(ctx, jobID, i, keepNew)
}

// rollbackDemoAccount rolls account target i back with the engine's
// rollback.
func (d *demoBackend) rollbackDemoAccount(ctx context.Context, jobID string, i int, keepNew bool) error {
	s, err := d.accountStep(ctx, jobID, i)
	if s == nil {
		return err
	}
	if err != nil {
		err = fmt.Errorf("roll back: %w", err)
		s.Update(func(a *rotation.AccountJob) { a.Error = err.Error() })
		return err
	}
	return s.Rollback(ctx, keepNew)
}

func (d *demoBackend) rotationAccounts(ctx context.Context, keyPath string) ([]rotation.AccountPlan, error) {
	d.mu.Lock()
	ki := d.keyIndexLocked(keyPath)
	if ki < 0 {
		d.mu.Unlock()
		return nil, fmt.Errorf("%s is not a private key in %s", keyPath, d.sshDir)
	}
	fp := d.keys[ki].Fingerprint
	d.mu.Unlock()
	listings, err := rotation.ListAccountsOf(ctx, demoAccounts{d})
	if err != nil {
		return nil, err
	}
	return rotation.PlanAccounts(listings, fp, nil, time.Now()), nil
}

// demoUnfinishedAccounts returns the names and IDs of the account targets
// that keep a demo job from being finished without force.
func demoUnfinishedAccounts(j *rotation.Job) (names, ids []string) {
	for _, a := range j.Accounts {
		switch a.State {
		case rotation.HostDone, rotation.HostUnsupported:
		default:
			names = append(names, a.Name+" (account)")
			ids = append(ids, a.AccountID)
		}
	}
	return names, ids
}
