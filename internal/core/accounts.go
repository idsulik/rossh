package core

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
)

// AccountView is a Git hosting or cloud account as rossh shows it. It never
// holds the token or any other credential.
type AccountView struct {
	Account accounts.Account `json:"account"`
	// Token says where the account's token is kept: in the OS secret
	// store ("store"), in memory until rossh quits ("memory"), or nowhere
	// ("none"), in which case it must be entered again.
	Token secrets.Location `json:"token"`
	// SSHEndpoint is where a new key is verified, such as git@github.com.
	SSHEndpoint string `json:"sshEndpoint"`
}

// AccountKeyList lists the SSH authentication keys of one account.
type AccountKeyList struct {
	AccountID string        `json:"accountId"`
	Keys      []gitprov.Key `json:"keys"`
	// Error says why the keys could not be listed; Keys is then empty.
	Error string `json:"error"`
	// Matches says, by fingerprint, what each listed key is to this
	// machine: a local key, a key a rossh rotation replaced, or unknown.
	Matches map[string]KeyMatch `json:"matches"`
	// MatchError says why the keys could not be compared with the local
	// keys; Matches is then empty.
	MatchError string `json:"matchError"`
}

// CloudStatus is the outcome of the last VM discovery of one cloud
// account.
type CloudStatus struct {
	AccountID string `json:"accountId"`
	// DiscoveredAt is when the VMs were last listed; zero if never.
	DiscoveredAt time.Time `json:"discoveredAt"`
	// VMs is how many running VMs were found.
	VMs int `json:"vms"`
	// Error says why the VMs could not be listed, or only partly.
	Error string `json:"error"`
}

// AccountListWorkers bounds how many accounts are listed at once.
const AccountListWorkers = 4

// discoveryTimeout bounds one discovery of all cloud accounts.
const discoveryTimeout = 90 * time.Second

// AccountView describes acc without its credentials.
func (c *Core) AccountView(acc accounts.Account) AccountView {
	v := AccountView{Account: acc, Token: secrets.LocationNone}
	if _, loc, err := c.Secrets.Get(acc.SecretKey()); err == nil {
		v.Token = loc
	}
	if acc.Provider.IsCloud() {
		return v
	}
	if ep, err := gitprov.SSHEndpointOf(acc); err == nil {
		v.SSHEndpoint = ep.String()
	}
	return v
}

// ListAccounts returns every account configured in rossh.
func (c *Core) ListAccounts() ([]AccountView, error) {
	list, err := c.Accounts.List()
	if err != nil {
		return nil, err
	}
	out := make([]AccountView, 0, len(list))
	for _, acc := range list {
		out = append(out, c.AccountView(acc))
	}
	return out, nil
}

// Provider returns the API client of a Git hosting account, with its token
// from the secret store.
func (c *Core) Provider(acc accounts.Account) (gitprov.Provider, string, error) {
	token, _, err := c.Secrets.Get(acc.SecretKey())
	switch {
	case errors.Is(err, secrets.ErrNotFound):
		return nil, "", fmt.Errorf("no token is stored for %s; enter it in Settings › Accounts", acc.Label())
	case err != nil:
		return nil, "", fmt.Errorf("the token of %s could not be read: %w; enter it again in Settings › Accounts", acc.Label(), err)
	}
	p, err := gitprov.New(acc, token, c.GitHTTP)
	if err != nil {
		return nil, "", errors.New(secrets.Redact(err.Error(), token))
	}
	return p, token, nil
}

// CloudProvider returns the API client of a cloud account and its
// credentials (for redaction), from the secret store.
func (c *Core) CloudProvider(acc accounts.Account) (cloud.Provider, cloud.Credentials, error) {
	stored, _, err := c.Secrets.Get(acc.SecretKey())
	switch {
	case errors.Is(err, secrets.ErrNotFound):
		return nil, cloud.Credentials{}, fmt.Errorf("no credentials are stored for %s; enter them in Settings › Accounts", acc.Label())
	case err != nil:
		return nil, cloud.Credentials{}, fmt.Errorf("the credentials of %s could not be read: %w; enter them again in Settings › Accounts", acc.Label(), err)
	}
	creds, err := cloud.DecodeCredentials(acc.Provider, stored)
	if err != nil {
		return nil, cloud.Credentials{}, err
	}
	p, err := cloud.New(acc, creds, c.CloudHTTP)
	if err != nil {
		return nil, creds, errors.New(secrets.Redact(err.Error(), creds.Secrets()...))
	}
	return p, creds, nil
}

// AccountKeys lists the SSH keys of every account. An account that cannot
// be listed carries an error instead of failing the call.
func (c *Core) AccountKeys(ctx context.Context) ([]AccountKeyList, error) {
	return c.AccountKeysOf(ctx, nil)
}

// AccountKeysOf is AccountKeys for the accounts that keep picks (all if
// keep is nil); only those are contacted.
func (c *Core) AccountKeysOf(ctx context.Context, keep func(accounts.Account) bool) ([]AccountKeyList, error) {
	all, err := c.Accounts.List()
	if err != nil {
		return nil, err
	}
	list := all[:0:0]
	for _, acc := range all {
		if keep == nil || keep(acc) {
			list = append(list, acc)
		}
	}
	out := make([]AccountKeyList, len(list))
	sem := make(chan struct{}, AccountListWorkers)
	var wg sync.WaitGroup
	for i, acc := range list {
		out[i].AccountID = acc.ID
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			if acc.Provider.IsCloud() {
				p, creds, err := c.CloudProvider(acc)
				if err == nil {
					out[i].Keys, err = ListCloudKeys(ctx, p)
				}
				if err != nil {
					out[i].Keys = nil
					out[i].Error = secrets.Redact(err.Error(), creds.Secrets()...)
				}
				return
			}
			p, token, err := c.Provider(acc)
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			keys, err := p.ListKeys(ctx)
			if err != nil {
				out[i].Error = secrets.Redact(err.Error(), token)
				return
			}
			out[i].Keys = keys
		})
	}
	wg.Wait()
	c.annotate(out)
	return out, nil
}

// KeyClassifier classifies keys against the private keys in ~/.ssh as they
// are now (including the staged keys of unfinished rotations) and the old
// keys of past rotations.
func (c *Core) KeyClassifier() (*KeyClassifier, error) {
	local, err := keys.Scan(c.SSHDir)
	if err != nil {
		return nil, err
	}
	jobs, err := c.Store.List()
	if err != nil {
		return nil, err
	}
	return NewKeyClassifier(local, jobs), nil
}

// annotate fills in the matches of every listed key.
func (c *Core) annotate(lists []AccountKeyList) {
	var cls *KeyClassifier
	var cerr error
	for i := range lists {
		if lists[i].Error != "" || len(lists[i].Keys) == 0 {
			continue
		}
		if cls == nil && cerr == nil {
			cls, cerr = c.KeyClassifier()
		}
		if cerr != nil {
			lists[i].MatchError = cerr.Error()
			continue
		}
		lists[i].Matches = map[string]KeyMatch{}
		for _, k := range lists[i].Keys {
			if k.Fingerprint != "" {
				lists[i].Matches[k.Fingerprint] = cls.Classify(k.Fingerprint)
			}
		}
	}
}

// removalHistoryLock names the cross-process lock of the key removal
// history file.
const removalHistoryLock = "key-removals"

// RemoveAccountKey removes one SSH authentication key from a Git hosting
// account, behind gitprov.RemoveKey's guards: never a key that is in ~/.ssh
// now, never a signing key, and only after listing the account's keys
// again and finding keyID with the same fingerprint. A 404 on delete means
// the key is already gone. Every attempt that reaches the guards is
// recorded in the key removal history; the token is never part of the
// record or the error.
func (c *Core) RemoveAccountKey(ctx context.Context, accountID, keyID, fingerprint string) (gitprov.Removal, error) {
	rem := gitprov.Removal{KeyID: keyID, Fingerprint: fingerprint}
	acc, err := c.Accounts.Get(accountID)
	if err != nil {
		return rem, err
	}
	if acc.Provider.IsCloud() {
		return rem, fmt.Errorf("%s is a cloud account; rossh removes keys only from Git hosting accounts", acc.Label())
	}
	if c.Removals == nil {
		return rem, errors.New("rossh has no place to record the removal, so nothing was removed")
	}
	p, token, err := c.Provider(acc)
	if err != nil {
		return rem, err
	}
	// One write per account at a time, in this process and across rossh
	// processes.
	unlock, err := rotation.LockAccount(ctx, c.Locks, acc.ID)
	if err != nil {
		return rem, err
	}
	defer unlock()
	// Neither rotation exception (ReplacedKey, OwnNewKey) is ever set
	// here: a key in ~/.ssh, staged keys included, is always refused.
	rem, err = gitprov.RemoveKey(ctx, p, gitprov.RemoveRequest{
		KeyID:       keyID,
		Fingerprint: fingerprint,
		Live:        c.liveKey,
	})
	rem.Error = secrets.Redact(rem.Error, token)
	if err != nil {
		// Keep a refusal recognisable (gitprov.IsRefused); drop any other
		// wrapped value, which could carry the token further.
		msg := secrets.Redact(err.Error(), token)
		if gitprov.IsRefused(err) {
			err = &gitprov.RefusedError{Reason: msg}
		} else {
			err = errors.New(msg)
		}
	}
	if herr := c.recordRemoval(ctx, acc, rem); herr != nil {
		if err == nil {
			err = fmt.Errorf("the key was handled (%s), but rossh could not record it in its history: %w", rem.Outcome, herr)
		}
	}
	return rem, err
}

// liveKey reports whether fp is one of the private keys in ~/.ssh right
// now, including the staged keys of unfinished rotations.
func (c *Core) liveKey(fp string) (string, bool, error) {
	local, err := keys.Scan(c.SSHDir)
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

func (c *Core) recordRemoval(ctx context.Context, acc accounts.Account, rem gitprov.Removal) error {
	if c.Locks != nil {
		unlock, err := c.Locks.Named(ctx, removalHistoryLock)
		if err != nil {
			return err
		}
		defer unlock()
	}
	_, err := c.Removals.Append(accounts.KeyRemoval{
		AccountID:   acc.ID,
		AccountName: acc.Label(),
		Provider:    acc.Provider,
		KeyID:       rem.KeyID,
		KeyTitle:    rem.Title,
		Fingerprint: rem.Fingerprint,
		Outcome:     string(rem.Outcome),
		Error:       rem.Error,
	})
	return err
}

// KeyRemovals returns the key removal history, newest first.
func (c *Core) KeyRemovals() ([]accounts.KeyRemoval, error) {
	if c.Removals == nil {
		return nil, nil
	}
	return c.Removals.List()
}

// errAccountIsTarget refuses the replacement after the rotation for an
// account that the rotation's own run updates.
func errAccountIsTarget(job *rotation.Job, acc accounts.Account) error {
	return fmt.Errorf("%s is updated by the run of rotation %s; retry or roll it back there", acc.Label(), job.ID)
}

// ReplaceOnAccount replaces the old key of a finalised rotation with the new
// one on a Git hosting account (add, verify over SSH, delete) and records
// the outcome in the job. It is for accounts that were not targets of the
// rotation (rotations started before accounts could be targets, or an
// account added later); a target account (Job.AccountIndex >= 0) is
// refused, since the run handles it. It holds the job's cross-process lock
// and the account's lock throughout; within one process the caller must
// keep other operations off the job.
func (c *Core) ReplaceOnAccount(ctx context.Context, jobID, accountID string) (gitprov.Replacement, error) {
	var rec gitprov.Replacement
	unlock, err := c.LockJob(ctx, jobID)
	if err != nil {
		return rec, err
	}
	defer unlock()
	job, err := c.Store.Load(jobID)
	if err != nil {
		return rec, err
	}
	if err := rotation.CheckGitSync(job); err != nil {
		return rec, err
	}
	acc, err := c.Accounts.Get(accountID)
	if err != nil {
		return rec, err
	}
	if acc.Provider.IsCloud() {
		return rec, fmt.Errorf("%s is a cloud account; use Replace on cloud account", acc.Label())
	}
	if job.AccountIndex(acc.ID) >= 0 {
		return rec, errAccountIsTarget(job, acc)
	}
	p, token, err := c.Provider(acc)
	if err != nil {
		return rec, err
	}
	unlockAcc, err := rotation.LockAccount(ctx, c.Locks, acc.ID)
	if err != nil {
		return rec, err
	}
	defer unlockAcc()
	signer, err := c.Keyring.Signer(ctx, job.LiveKeyPath())
	if err == nil && ssh.FingerprintSHA256(signer.PublicKey()) != job.NewFingerprint {
		// The keyring may still cache the key that lived at this path
		// before the rotation; read the file again.
		c.Keyring.Forget(job.LiveKeyPath())
		signer, err = c.Keyring.Signer(ctx, job.LiveKeyPath())
	}
	if err != nil {
		return rec, fmt.Errorf("load the new key: %w", err)
	}
	if fp := ssh.FingerprintSHA256(signer.PublicKey()); fp != job.NewFingerprint {
		return rec, fmt.Errorf("%s is no longer the new key of this rotation (%s, expected %s)", job.LiveKeyPath(), fp, job.NewFingerprint)
	}
	v := c.GitVerifier
	if v == nil {
		inv, err := c.Inventory()
		if err != nil {
			return rec, err
		}
		v = &gitprov.SSHVerifier{Dialer: c.Dialer(inv), Resolve: inv.Resolve}
	}
	e := c.recordEngine()
	rec, err = gitprov.Replace(ctx, p, v, gitprov.ReplaceRequest{
		Account:        acc,
		OldFingerprint: job.OldKey.Fingerprint,
		NewPublicKey:   job.NewAuthorizedLine,
		NewSigner:      signer,
		Record: func(rep gitprov.Replacement) error {
			rep.Error = secrets.Redact(rep.Error, token)
			_, err := e.RecordGitReplacement(jobID, rep)
			return err
		},
	})
	rec.Error = secrets.Redact(rec.Error, token)
	if err != nil {
		return rec, errors.New(secrets.Redact(err.Error(), token))
	}
	return rec, nil
}

// ReplaceOnCloudAccount replaces the old key of a finalised rotation with
// the new one in a cloud account's key list and records the outcome in the
// job. Like ReplaceOnAccount, it refuses an account that is a target of the
// rotation. It holds the job's cross-process lock and the account's lock
// throughout; within one process the caller must keep other operations off
// the job.
func (c *Core) ReplaceOnCloudAccount(ctx context.Context, jobID, accountID string) (cloud.Replacement, error) {
	var rec cloud.Replacement
	unlock, err := c.LockJob(ctx, jobID)
	if err != nil {
		return rec, err
	}
	defer unlock()
	job, err := c.Store.Load(jobID)
	if err != nil {
		return rec, err
	}
	if err := rotation.CheckCloudSync(job); err != nil {
		return rec, err
	}
	acc, err := c.Accounts.Get(accountID)
	if err != nil {
		return rec, err
	}
	if !acc.Provider.IsCloud() {
		return rec, fmt.Errorf("%s is not a cloud account", acc.Label())
	}
	if job.AccountIndex(acc.ID) >= 0 {
		return rec, errAccountIsTarget(job, acc)
	}
	p, creds, err := c.CloudProvider(acc)
	if err != nil {
		return rec, err
	}
	unlockAcc, err := rotation.LockAccount(ctx, c.Locks, acc.ID)
	if err != nil {
		return rec, err
	}
	defer unlockAcc()
	redact := func(s string) string { return secrets.Redact(s, creds.Secrets()...) }
	var previous *cloud.Replacement
	if prev, ok := job.CloudReplacement(accountID); ok {
		previous = &prev
	}
	e := c.recordEngine()
	rec, err = cloud.Replace(ctx, p, cloud.ReplaceRequest{
		Account:        acc,
		Previous:       previous,
		OldFingerprint: job.OldKey.Fingerprint,
		NewPublicKey:   job.NewAuthorizedLine,
		Record: func(rep cloud.Replacement) error {
			rep = RedactReplacement(rep, redact)
			_, err := e.RecordCloudReplacement(jobID, rep)
			return err
		},
	})
	rec = RedactReplacement(rec, redact)
	if err != nil {
		return rec, errors.New(redact(err.Error()))
	}
	return rec, nil
}

// RedactReplacement clears credentials from every message of rec.
func RedactReplacement(rec cloud.Replacement, redact func(string) string) cloud.Replacement {
	rec = rec.Clone()
	rec.Error = redact(rec.Error)
	for i := range rec.Changes {
		rec.Changes[i].Error = redact(rec.Changes[i].Error)
	}
	return rec
}

// CloudStatusOf summarizes a stored discovery.
func CloudStatusOf(d inventory.CloudDiscovery) CloudStatus {
	return CloudStatus{AccountID: d.AccountID, DiscoveredAt: d.DiscoveredAt, VMs: len(d.VMs), Error: d.Error}
}

// CloudKeysAsGit presents a cloud account's keys in the shape used for
// every account's key list. An AWS key pair's region is added to its title.
func CloudKeysAsGit(ks []cloud.Key) []gitprov.Key {
	out := make([]gitprov.Key, 0, len(ks))
	for _, k := range ks {
		title := k.Name
		id := k.ID
		if k.Region != "" {
			title += " (" + k.Region + ")"
			id = k.Region + "/" + k.ID
		}
		out = append(out, gitprov.WithType(gitprov.Key{ID: id, Title: title, PublicKey: k.PublicKey, Fingerprint: k.Fingerprint, CreatedAt: k.CreatedAt}))
	}
	return out
}

// ListCloudKeys lists a cloud account's keys. A listing that missed some
// regions is an error: the account must then show as not checked, never as
// not holding a key.
func ListCloudKeys(ctx context.Context, p cloud.Provider) ([]gitprov.Key, error) {
	ks, err := p.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	return CloudKeysAsGit(ks), nil
}

// DiscoverCloud lists the running VMs of every cloud account and keeps them
// as inventory hosts. Without cloud accounts it contacts nothing.
func (c *Core) DiscoverCloud(ctx context.Context) ([]CloudStatus, error) {
	list, err := c.Accounts.List()
	if err != nil {
		return nil, err
	}
	var cloudAccs []accounts.Account
	for _, acc := range list {
		if acc.Provider.IsCloud() {
			cloudAccs = append(cloudAccs, acc)
		}
	}
	if len(cloudAccs) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	out := make([]CloudStatus, len(cloudAccs))
	sem := make(chan struct{}, AccountListWorkers)
	var wg sync.WaitGroup
	for i, acc := range cloudAccs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			d := inventory.CloudDiscovery{AccountID: acc.ID, DiscoveredAt: time.Now().UTC().Truncate(time.Second)}
			p, creds, err := c.CloudProvider(acc)
			if err == nil {
				d.VMs, err = p.ListVMs(ctx)
			}
			if err != nil {
				d.Error = secrets.Redact(err.Error(), creds.Secrets()...)
			}
			if perr := c.CloudHosts.Put(d); perr != nil && d.Error == "" {
				d.Error = perr.Error()
			}
			out[i] = CloudStatusOf(d)
		})
	}
	wg.Wait()
	return out, nil
}

// CloudDiscoveries returns the outcome of the last discovery of each cloud
// account, without contacting any provider.
func (c *Core) CloudDiscoveries() ([]CloudStatus, error) {
	ds, err := c.CloudHosts.List()
	if err != nil {
		return nil, err
	}
	out := make([]CloudStatus, 0, len(ds))
	for _, d := range ds {
		out = append(out, CloudStatusOf(d))
	}
	return out, nil
}
