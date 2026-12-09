package rotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
)

// AccountKind tells Git hosting accounts from cloud accounts.
type AccountKind string

const (
	// AccountGit is a GitHub, GitLab or Bitbucket account: its SSH
	// authentication keys are updated, and the new key is verified with an
	// SSH login to the provider.
	AccountGit AccountKind = "git"
	// AccountCloud is a Hetzner, DigitalOcean or AWS account: its SSH key
	// list (for AWS, the key pairs of each region) is updated. It is used
	// only when a VM is created, so nothing can be verified.
	AccountCloud AccountKind = "cloud"
)

// errAccountOldKeyMissing makes an account target unsupported when the old
// key is no longer on it and nothing was changed there. Like a host
// without the old key, it does not keep the rotation from being finished.
var errAccountOldKeyMissing = errors.New("the old key is no longer on this account, so nothing was changed")

// AccountKeyRef is one entry of a key on an account.
type AccountKeyRef struct {
	// ID is the provider's ID of the entry (an AWS key pair ID).
	ID string `json:"id"`
	// Name is the key's title (Git) or name (cloud).
	Name string `json:"name"`
	// Region is the AWS region of a key pair; "" otherwise.
	Region string `json:"region,omitempty"`
}

// AccountJob is the per-account record of a rotation: a Git hosting or
// cloud account whose key list the run updates, next to the hosts.
//
// It uses the host states, with these meanings:
//
//   - HostPending: nothing was done on the account yet.
//   - HostNewAdded: the new key was added (Git), or the key list is being
//     changed (cloud); the old key is normally still there. With an error
//     set, the step was interrupted or its outcome is unknown, and Resume
//     or Retry looks at the account again.
//   - HostVerified (Git): an SSH login to the provider with only the new
//     key succeeded; the old key is still there.
//   - HostDone: the new key replaced the old one.
//   - HostPartial: the new key is in place, but an old entry was kept (it
//     could not be removed, or it is also a GitLab signing key), or some
//     AWS regions could not be checked. Error says which. Retry is safe.
//   - HostFailed: the new key could not be added or verified; the old key
//     is untouched and the new one was removed again. On AWS, Error may
//     instead say that a region's old key pair was deleted but the new key
//     could not be imported there; Retry imports it.
//   - HostUnsupported: the old key was no longer on the account when the
//     run reached it; nothing was changed.
//   - HostRolledBack: the account was rolled back (see KeptNewKey).
//
// It holds IDs, names, fingerprints and public keys only, never a token or
// other credential.
type AccountJob struct {
	AccountID string            `json:"accountId"`
	Provider  accounts.Provider `json:"provider"`
	Kind      AccountKind       `json:"kind"`
	// Name is the account's display name when the rotation started.
	Name string `json:"name"`
	// Endpoint (Git accounts) is the SSH endpoint the new key is verified
	// against, such as git@github.com.
	Endpoint string    `json:"endpoint,omitempty"`
	State    HostState `json:"state"`
	// Error describes the last failure, or why the account is
	// unsupported.
	Error string `json:"error"`
	// OldPublicKey is the old key in authorized_keys form, as the account
	// listed it when the rotation started; a rollback adds it again.
	OldPublicKey string `json:"oldPublicKey"`
	// OldKeys are the old key's entries on the account when the rotation
	// started (for AWS, one per region).
	OldKeys []AccountKeyRef `json:"oldKeys"`
	// NewTitle (Git) is the title of the new key, recorded before it is
	// added; NewKeyID its provider ID once added.
	NewTitle string `json:"newTitle,omitempty"`
	NewKeyID string `json:"newKeyId,omitempty"`
	// Verified (Git) is set once an SSH login with only the new key
	// succeeded.
	Verified bool `json:"verified"`
	// RemovedKeyIDs (Git) are the old key's entries that were removed.
	RemovedKeyIDs []string `json:"removedKeyIds,omitempty"`
	// Cloud (cloud accounts) is the latest record of the key list
	// replacement, with the outcome per entry (per region on AWS) in
	// Cloud.Changes and the AWS regions that could not be listed in
	// Cloud.UncheckedRegions.
	Cloud *cloud.Replacement `json:"cloud,omitempty"`
	// KeptNewKey is set when the account was rolled back after the
	// rotation was finished: the old key was added again and the new key
	// kept, so the account holds both.
	KeptNewKey bool      `json:"keptNewKey"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// Clone returns a deep copy of a.
func (a AccountJob) Clone() AccountJob {
	a.OldKeys = slices.Clone(a.OldKeys)
	a.RemovedKeyIDs = slices.Clone(a.RemovedKeyIDs)
	if a.Cloud != nil {
		c := a.Cloud.Clone()
		a.Cloud = &c
	}
	return a
}

// oldName is the name of the old key's first entry in region.
func (a AccountJob) oldName(region string) string {
	for _, k := range a.OldKeys {
		if k.Region == region {
			return k.Name
		}
	}
	return ""
}

// AccountClient is the API of one account, opened with its stored
// credentials.
type AccountClient struct {
	Account accounts.Account
	// Git and Verifier are set for a Git hosting account.
	Git      gitprov.Provider
	Verifier gitprov.Verifier
	// Cloud is set for a cloud account.
	Cloud cloud.Provider
	// Redact, if set, removes the account's credentials from a message.
	// Every message recorded in a job goes through it.
	Redact func(string) string
}

// Kind is the kind of account c opens.
func (c *AccountClient) Kind() AccountKind {
	if c.Cloud != nil {
		return AccountCloud
	}
	return AccountGit
}

func (c *AccountClient) redact(s string) string {
	if c == nil || c.Redact == nil {
		return s
	}
	return c.Redact(s)
}

// AccountBackend gives a rotation access to the Git hosting and cloud
// accounts configured in rossh.
type AccountBackend interface {
	// List returns every configured account.
	List() ([]accounts.Account, error)
	// Open returns the API of an account, with its stored credentials. An
	// account without a token is an error. Errors never hold a
	// credential.
	Open(ctx context.Context, accountID string) (*AccountClient, error)
}

// accountLocks serialises the writes to one account's key list within this
// process, whatever operation they belong to (a rotation run, a rollback,
// Remove in Settings, a replacement after the rotation). It is shared by
// every Engine and by core.
var accountLocks = &endpointLocks{m: map[string]chan struct{}{}}

// LockAccount takes the lock of an account: the in-process lock, then, with
// locks, the cross-process lock "account-<id>" that other rossh processes
// honour. Every write to an account's key list holds it. If ctx ends first,
// its error is returned and nothing is held. The returned unlock may be
// called more than once.
func LockAccount(ctx context.Context, locks *appdata.Locks, accountID string) (unlock func(), err error) {
	ch := accountLocks.get(accountID)
	select {
	case ch <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	fileUnlock := func() {}
	if locks != nil {
		fu, err := locks.Named(ctx, "account-"+accountID)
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

// AccountListing is a fresh listing of one account's keys.
type AccountListing struct {
	Account accounts.Account
	Kind    AccountKind
	// Endpoint (Git accounts) is the SSH endpoint the new key would be
	// verified against.
	Endpoint  string
	GitKeys   []gitprov.Key
	CloudKeys []cloud.Key
	// Error says why the keys could not be listed (no token, a provider
	// error). With UncheckedRegions, it describes a partial AWS listing:
	// the keys of the other regions are listed.
	Error            string
	UncheckedRegions []string
}

// ListAccount lists the keys of the account behind c. An error is recorded
// in the listing, already redacted.
func ListAccount(ctx context.Context, c *AccountClient) AccountListing {
	l := AccountListing{Account: c.Account, Kind: c.Kind()}
	switch {
	case c.Cloud != nil:
		ks, err := c.Cloud.ListKeys(ctx)
		var re *cloud.RegionError
		if errors.As(err, &re) {
			l.UncheckedRegions = re.Regions()
		}
		if err != nil {
			l.Error = c.redact(err.Error())
		}
		l.CloudKeys = ks
	case c.Git != nil:
		l.Endpoint = c.Git.SSHEndpoint().String()
		ks, err := c.Git.ListKeys(ctx)
		if err != nil {
			l.Error = c.redact(err.Error())
			break
		}
		l.GitKeys = ks
	default:
		l.Error = "rossh cannot reach this account"
	}
	return l
}

// oldEntries returns the entries of the key oldFP in the listing.
func (l AccountListing) oldEntries(oldFP string) []AccountKeyRef {
	var out []AccountKeyRef
	for _, k := range l.GitKeys {
		if k.Fingerprint == oldFP {
			out = append(out, AccountKeyRef{ID: k.ID, Name: k.Title})
		}
	}
	for _, k := range l.CloudKeys {
		if k.Fingerprint == oldFP {
			out = append(out, AccountKeyRef{ID: k.ID, Name: k.Name, Region: k.Region})
		}
	}
	return out
}

// oldPublicKey returns the old key as the listing shows it.
func (l AccountListing) oldPublicKey(oldFP string) string {
	for _, k := range l.GitKeys {
		if k.Fingerprint == oldFP {
			return k.PublicKey
		}
	}
	for _, k := range l.CloudKeys {
		if k.Fingerprint == oldFP {
			return k.PublicKey
		}
	}
	return ""
}

// holdError says why an account cannot be a target of a rotation of oldFP,
// or "" if it can: its listing failed (fully, or in the regions that would
// have to hold the key), or it does not hold the key.
func (l AccountListing) holdError(oldFP string) (msg string, unknown bool) {
	held := len(l.oldEntries(oldFP)) > 0
	switch {
	case held:
		return "", false
	case l.Error != "":
		return "its keys could not be listed: " + l.Error, true
	}
	return "it does not hold the old key", false
}

// ListAccounts lists the keys of every configured account, a few at a
// time (see ListAccountsOf); nothing without Accounts.
func (e *Engine) ListAccounts(ctx context.Context) ([]AccountListing, error) {
	if e.Accounts == nil {
		return nil, nil
	}
	return ListAccountsOf(ctx, e.Accounts)
}

// ListAccountsOf lists the keys of every account of b, a few at a time. An
// account that cannot be opened or listed carries the error in its
// listing.
func ListAccountsOf(ctx context.Context, b AccountBackend) ([]AccountListing, error) {
	all, err := b.List()
	if err != nil {
		return nil, err
	}
	out := make([]AccountListing, len(all))
	sem := make(chan struct{}, accountWorkers)
	var wg sync.WaitGroup
	for i, acc := range all {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			c, err := b.Open(ctx, acc.ID)
			if err != nil {
				out[i] = AccountListing{Account: acc, Kind: kindOf(acc), Error: err.Error()}
				return
			}
			out[i] = ListAccount(ctx, c)
		})
	}
	wg.Wait()
	return out, nil
}

// accountWorkers bounds how many accounts are listed or changed at once.
const accountWorkers = 4

func kindOf(a accounts.Account) AccountKind {
	if a.Provider.IsCloud() {
		return AccountCloud
	}
	return AccountGit
}

// Account plan statuses.
const (
	// AccountHolds: the account's fresh listing holds the old key; it can
	// be selected, and is by default.
	AccountHolds = "holds"
	// AccountNotHeld: the listing succeeded and does not hold the old key.
	AccountNotHeld = "not_held"
	// AccountUnknown: the keys could not be listed (no token, a provider
	// error, or AWS regions that failed), so whether the account holds
	// the old key is unknown. It cannot be selected; Reason says why.
	AccountUnknown = "unknown"
)

// AccountPlanStep is one planned action of a rotation on an account.
type AccountPlanStep struct {
	// Action is "add", "verify" or "remove" (Git), or "replace" (cloud).
	Action string `json:"action"`
	// Region is the AWS region of a "replace" step; "" otherwise.
	Region string `json:"region,omitempty"`
	// Text describes the step.
	Text string `json:"text"`
}

// AccountPlan describes one configured account as a target of a rotation:
// whether it can be selected and, if it can, what the run would do there.
type AccountPlan struct {
	AccountID string            `json:"accountId"`
	Provider  accounts.Provider `json:"provider"`
	Kind      AccountKind       `json:"kind"`
	Name      string            `json:"name"`
	// Status is AccountHolds, AccountNotHeld or AccountUnknown.
	Status string `json:"status"`
	// Selectable reports whether the account can be a target: its
	// listing holds the old key. Reason says why not.
	Selectable bool   `json:"selectable"`
	Reason     string `json:"reason"`
	// Selected reports whether the request names the account (in a
	// preview; false in the default selection).
	Selected bool `json:"selected"`
	// Endpoint (Git accounts) is where the new key would be verified.
	Endpoint string `json:"endpoint,omitempty"`
	// OldKeys are the old key's entries on the account.
	OldKeys []AccountKeyRef `json:"oldKeys"`
	// UncheckedRegions are AWS regions whose key pairs could not be
	// listed; they may hold the old key too.
	UncheckedRegions []string `json:"uncheckedRegions"`
	// Steps are what the run would do there, in order; empty unless
	// Selectable.
	Steps []AccountPlanStep `json:"steps"`
}

// PlanAccounts describes every listed account as a target of a rotation of
// the key oldFP. selected are the account IDs of the request (nil for the
// default selection, which is every selectable account).
func PlanAccounts(listings []AccountListing, oldFP string, selected []string, now time.Time) []AccountPlan {
	out := make([]AccountPlan, 0, len(listings))
	for _, l := range listings {
		p := AccountPlan{
			AccountID:        l.Account.ID,
			Provider:         l.Account.Provider,
			Kind:             l.Kind,
			Name:             l.Account.Label(),
			Selected:         slices.Contains(selected, l.Account.ID),
			Endpoint:         l.Endpoint,
			OldKeys:          l.oldEntries(oldFP),
			UncheckedRegions: nonNilStrings(l.UncheckedRegions),
			Steps:            []AccountPlanStep{},
		}
		if p.OldKeys == nil {
			p.OldKeys = []AccountKeyRef{}
		}
		msg, unknown := l.holdError(oldFP)
		switch {
		case msg == "":
			p.Status, p.Selectable = AccountHolds, true
			p.Steps = planSteps(l, p.OldKeys, now)
		case unknown:
			p.Status, p.Reason = AccountUnknown, "Its keys could not be listed, so rossh cannot tell whether it holds the old key: "+l.Error
		default:
			p.Status, p.Reason = AccountNotHeld, "It does not hold the old key."
		}
		if p.Selectable && len(l.UncheckedRegions) > 0 {
			p.Reason = fmt.Sprintf("The key pairs of %s could not be listed; they may hold the old key too, and stay unchanged.", strings.Join(l.UncheckedRegions, ", "))
		}
		out = append(out, p)
	}
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// planSteps lists what the run would do on an account that holds the old
// key, following runGit and cloud.Replace.
func planSteps(l AccountListing, olds []AccountKeyRef, now time.Time) []AccountPlanStep {
	if l.Kind == AccountGit {
		title := gitprov.NewTitle(olds[0].Name, now)
		names := make([]string, len(olds))
		for i, k := range olds {
			names[i] = fmt.Sprintf("%q", k.Name)
		}
		return []AccountPlanStep{
			{Action: "add", Text: fmt.Sprintf("Add the new key as %q.", title)},
			{Action: "verify", Text: fmt.Sprintf("Verify an SSH login to %s with only the new key; if it fails, remove the new key again and keep the old one.", l.Endpoint)},
			{Action: "remove", Text: "Remove the old key " + strings.Join(names, ", ") + "."},
		}
	}
	var out []AccountPlanStep
	switch l.Account.Provider {
	case accounts.AWS:
		seen := map[string]bool{}
		for _, k := range olds {
			if seen[k.Region+"\x00"+k.Name] {
				continue
			}
			seen[k.Region+"\x00"+k.Name] = true
			out = append(out, AccountPlanStep{Action: "replace", Region: k.Region,
				Text: fmt.Sprintf("Replace the key pair %q in %s: delete the old pair, then import the new key under the same name.", k.Name, k.Region)})
		}
	case accounts.DigitalOcean:
		out = append(out, AccountPlanStep{Action: "replace",
			Text: fmt.Sprintf("Add the new key as %q, then delete the old key.", olds[0].Name)})
	default:
		out = append(out, AccountPlanStep{Action: "replace",
			Text: fmt.Sprintf("Add the new key as %q, then delete the old key %q.", cloud.NewName(olds[0].Name, now), olds[0].Name)})
	}
	return out
}

// AddAccounts adds the account plans to a preview of a request that
// selects the accounts selected, with a warning for each selected account
// that Start would refuse.
func (p *Preview) AddAccounts(plans []AccountPlan, selected []string) {
	p.Accounts = plans
	if p.Accounts == nil {
		p.Accounts = []AccountPlan{}
	}
	for _, id := range dedup(selected) {
		i := slices.IndexFunc(plans, func(a AccountPlan) bool { return a.AccountID == id })
		switch {
		case i < 0:
			p.Warnings = append(p.Warnings, fmt.Sprintf("Unknown account %q.", id))
		case !plans[i].Selectable:
			p.Warnings = append(p.Warnings, fmt.Sprintf("%s cannot be updated: %s", plans[i].Name, plans[i].Reason))
		}
	}
}

func dedup(ids []string) []string {
	var out []string
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// prepareAccounts is PrepareAccounts with the engine's accounts.
func (e *Engine) prepareAccounts(ctx context.Context, ids []string, oldFP string, now time.Time) ([]AccountJob, error) {
	if len(dedup(ids)) == 0 {
		return nil, nil
	}
	if e.Accounts == nil {
		return nil, errors.New("rossh cannot update accounts here")
	}
	if e.SSHDir == "" {
		return nil, errors.New("rotation: Engine needs SSHDir to update accounts")
	}
	return PrepareAccounts(ctx, e.Accounts, ids, oldFP, now)
}

// PrepareAccounts checks the accounts of a rotation request against fresh
// listings, before anything is changed: each must exist, have its
// credentials and hold the old key oldFP. It returns their records, in
// pending state, or an error that names every account that cannot be a
// target (including one whose listing failed).
func PrepareAccounts(ctx context.Context, b AccountBackend, ids []string, oldFP string, now time.Time) ([]AccountJob, error) {
	ids = dedup(ids)
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]AccountJob, len(ids))
	errs := make([]error, len(ids))
	sem := make(chan struct{}, accountWorkers)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			c, err := b.Open(ctx, id)
			if err != nil {
				errs[i] = fmt.Errorf("account %s: %w", id, err)
				return
			}
			l := ListAccount(ctx, c)
			name := c.Account.Label()
			if msg, _ := l.holdError(oldFP); msg != "" {
				errs[i] = fmt.Errorf("%s cannot be updated, because %s; deselect it", name, msg)
				return
			}
			out[i] = AccountJob{
				AccountID:    c.Account.ID,
				Provider:     c.Account.Provider,
				Kind:         c.Kind(),
				Name:         name,
				Endpoint:     l.Endpoint,
				State:        HostPending,
				OldPublicKey: l.oldPublicKey(oldFP),
				OldKeys:      l.oldEntries(oldFP),
				UpdatedAt:    now.UTC(),
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

// liveKey reports whether fp is one of the private keys in SSHDir right
// now, including the staged keys of unfinished rotations: the Live guard of
// gitprov.RemoveKey.
func (e *Engine) liveKey(fp string) (string, bool, error) {
	if e.SSHDir == "" {
		return "", false, errors.New("the SSH directory is unknown")
	}
	local, err := keys.Scan(e.SSHDir)
	if err != nil {
		return "", false, err
	}
	for _, k := range local {
		if k.Fingerprint == fp {
			return k.PrivatePath, true, nil
		}
	}
	return "", false, nil
}

// account returns a copy of account target i.
func (r *run) account(i int) AccountJob {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.job.Accounts[i].Clone()
}

// updateAccount applies f to account target i, persists the job and emits
// an event. A non-nil error means the change is in memory but not on disk.
func (r *run) updateAccount(i int, f func(a *AccountJob)) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(&r.job.Accounts[i])
	r.job.Accounts[i].UpdatedAt = r.e.now().UTC()
	return r.saveLocked()
}

// accountStep returns the step of account target i, with the account's API
// opened (err if it cannot be).
func (e *Engine) accountStep(ctx context.Context, r *run, signer ssh.Signer, i int) (*AccountStep, error) {
	s := &AccountStep{
		OldFingerprint: r.job.OldKey.Fingerprint,
		NewFingerprint: r.job.NewFingerprint,
		NewPublicKey:   r.job.NewAuthorizedLine,
		Signer:         signer,
		Live:           e.liveKey,
		Now:            e.now,
		VerifyDelays:   e.AccountVerifyDelays,
		Get:            func() AccountJob { return r.account(i) },
		Update:         func(f func(*AccountJob)) error { return r.updateAccount(i, f) },
	}
	if e.Accounts == nil {
		return s, errors.New("rossh cannot update accounts here")
	}
	c, err := e.Accounts.Open(ctx, r.account(i).AccountID)
	if err != nil {
		return s, err
	}
	s.Client = c
	return s, nil
}

// runAccounts runs the account targets at idx, a few at a time. Accounts
// not started when ctx is cancelled are left as they are.
func (e *Engine) runAccounts(ctx context.Context, r *run, signer ssh.Signer, idx []int) {
	sem := make(chan struct{}, accountWorkers)
	var wg sync.WaitGroup
	for _, i := range idx {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			e.accountTarget(ctx, r, signer, i)
		})
	}
	wg.Wait()
}

// accountTarget runs one account target under the account's lock.
func (e *Engine) accountTarget(ctx context.Context, r *run, signer ssh.Signer, i int) {
	if ctx.Err() != nil {
		return // not started; Resume will run it
	}
	unlock, err := LockAccount(ctx, e.Locks, r.account(i).AccountID)
	if err != nil {
		if ctx.Err() == nil {
			r.updateAccount(i, func(a *AccountJob) { a.Error = err.Error() })
		}
		return
	}
	defer unlock()
	s, err := e.accountStep(ctx, r, signer, i)
	if err != nil {
		s.Stop(ctx, err)
		return
	}
	s.Run(ctx)
}

// unfinishedAccounts returns the account targets that keep Finalize from
// finishing without force: every account that is not done, except one that
// is unsupported because the old key was no longer on it.
func unfinishedAccounts(job *Job) []AccountJob {
	var out []AccountJob
	for _, a := range job.Accounts {
		switch {
		case a.State == HostDone:
		case a.State == HostUnsupported && a.Error == errAccountOldKeyMissing.Error():
		default:
			out = append(out, a)
		}
	}
	return out
}

// accountsNeedingOldKey lists the account targets of a finalised job that
// may still hold only the old key, so deleting the archived old key could
// cut the user off from them: every account that is not done cleanly, not
// rolled back with the new key kept, and not unsupported for a missing old
// key.
func accountsNeedingOldKey(job *Job) []string {
	var out []string
	for _, a := range job.Accounts {
		switch {
		case a.State == HostDone && a.Error == "":
		case a.State == HostRolledBack && a.KeptNewKey:
		case a.State == HostUnsupported && a.Error == errAccountOldKeyMissing.Error():
		default:
			out = append(out, a.Name)
		}
	}
	return out
}

// RetryAccounts runs the steps again for the given account targets of a
// rotation, such as failed, partial or interrupted ones. Accounts that are
// done are skipped; rolled-back accounts and accounts outside the job are
// refused.
func (e *Engine) RetryAccounts(ctx context.Context, jobID string, accountIDs []string) error {
	if len(accountIDs) == 0 {
		return errors.New("no accounts selected")
	}
	return e.RetryTargets(ctx, jobID, nil, accountIDs)
}

// RollbackAccount rolls one account target of a rotation back: the old key
// is added again if it is missing, and the job's new key is removed (after
// the rotation was finished, a new key verified there is kept instead, so
// the account holds both, like a host). Calling it again finishes an
// interrupted rollback.
func (e *Engine) RollbackAccount(ctx context.Context, jobID, accountID string) error {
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
	if !job.IsRotate() {
		return fmt.Errorf("%w: job %s is a %s job and has no accounts", ErrNotApplicable, job.ID, job.Kind)
	}
	switch {
	case job.State == JobFinalized:
	case job.State == JobRunning || job.State == JobAwaitingFinalize:
		if job.Finalize != nil {
			return fmt.Errorf("finalisation of job %s has started; finish it or revert the job", job.ID)
		}
	default:
		return fmt.Errorf("job %s is %s; its accounts cannot be rolled back", job.ID, job.State)
	}
	i := job.AccountIndex(accountID)
	if i < 0 {
		return fmt.Errorf("account %q is not part of job %s", accountID, job.ID)
	}
	switch a := job.Accounts[i]; {
	case a.State == HostRolledBack:
		return fmt.Errorf("%s is already rolled back", a.Name)
	case !a.NeedsRevert():
		return fmt.Errorf("%s was never changed, so there is nothing to roll back", a.Name)
	}
	r := &run{e: e, job: job}
	return e.rollbackAccount(ctx, r, i, job.State == JobFinalized)
}

// NeedsRevert reports whether account target a may hold the new key or
// miss the old one: something was written there, or a write was about to
// be made. A rollback or revert works on exactly these accounts.
func (a AccountJob) NeedsRevert() bool {
	switch a.State {
	case HostRolledBack:
		return a.KeptNewKey
	case HostUnsupported:
		return false
	case HostPending:
		return a.NewTitle != "" || a.Cloud != nil
	}
	return true
}

// rollbackAccount rolls account target i back under the account's lock.
// Failures are recorded on the account and returned.
func (e *Engine) rollbackAccount(ctx context.Context, r *run, i int, keepNew bool) error {
	a := r.account(i)
	unlock, err := LockAccount(ctx, e.Locks, a.AccountID)
	if err != nil {
		return fmt.Errorf("roll back %s: %w", a.Name, err)
	}
	defer unlock()
	s, err := e.accountStep(ctx, r, nil, i)
	if err != nil {
		err = fmt.Errorf("roll back %s: %w", a.Name, err)
		r.updateAccount(i, func(aj *AccountJob) { aj.Error = err.Error() })
		return err
	}
	return s.Rollback(ctx, keepNew)
}

// notAllTargetsDone is ErrNotAllHostsDone for a job that has account
// targets.
type notAllTargetsDone struct{}

func (notAllTargetsDone) Error() string {
	return "some hosts or accounts are not done; use force to finish anyway"
}

func (notAllTargetsDone) Is(target error) bool { return target == ErrNotAllHostsDone }
