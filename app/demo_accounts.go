package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
)

// Demo Git hosting accounts: fictional, in memory, never contacting a
// provider or the secret store. Tokens typed in demo mode are dropped.
//
// Scripted behavior:
//   - "Personal GitHub" holds id_rsa and the id_ed25519 that the finished
//     rotation in the history replaced, so that rotation offers "Replace".
//   - "Acme GitLab" (self-managed) holds id_rsa; the first verification of
//     a new key times out, so the account ends Partial; a retry succeeds.
//   - "Bitbucket" has no stored token (as after a launch without a secret
//     store); it asks for one before it can be used.

type demoAccount struct {
	acc   accounts.Account
	token secrets.Location
	keys  []gitprov.Key
	login string
	// verifyFailures is how many verifications fail before one succeeds.
	verifyFailures int
	nextID         int

	// Cloud accounts (demo_cloud.go): the key list, the running VMs and
	// the last discovery. listFailures and discoverFailures are how many
	// key or VM listings fail before one succeeds.
	cloudKeys        []cloud.Key
	vms              []cloud.VM
	discoveredAt     time.Time
	discoverErr      string
	listFailures     int
	discoverFailures int
	importFailures   int
}

func (d *demoBackend) seedAccounts() {
	now := time.Now().UTC().Truncate(time.Second)
	key := func(id int, title, line string, created time.Time) gitprov.Key {
		pub, _, _, fp := demoParseLine(line)
		return gitprov.WithType(gitprov.Key{
			ID: strconv.Itoa(id), Title: title, Fingerprint: fp, CreatedAt: created,
			PublicKey: string(ssh.MarshalAuthorizedKey(pub)[:len(ssh.MarshalAuthorizedKey(pub))-1]),
		})
	}
	gitlabKey := func(k gitprov.Key, usage string, lastUsed, expires time.Time) gitprov.Key {
		k.UsageType = usage
		k.AlsoSigning = usage == "auth_and_signing"
		if !lastUsed.IsZero() {
			k.LastUsedAt = &lastUsed
		}
		if !expires.IsZero() {
			k.ExpiresAt = &expires
		}
		return k
	}
	d.accounts = []*demoAccount{
		{
			acc:   accounts.Account{ID: "de30000000000001", Provider: accounts.GitHub, Name: "Personal GitHub", CreatedAt: now.AddDate(0, -2, 0)},
			token: secrets.LocationStore,
			login: "alex-demo",
			keys: []gitprov.Key{
				key(41001, "MacBook Pro 2019", demoRSALine, now.AddDate(-6, -2, 0)),
				key(41002, "Workstation", demoOldEd25519Line, now.AddDate(-3, -1, 0)),
				key(41003, "Old MacBook", demoForeign["old-laptop"], now.AddDate(-4, 0, 0)),
			},
			nextID: 41100,
		},
		{
			acc:   accounts.Account{ID: "de30000000000002", Provider: accounts.GitLab, Name: "Acme GitLab", BaseURL: "https://gitlab.example.com", CreatedAt: now.AddDate(0, -1, 0)},
			token: secrets.LocationStore,
			login: "alex",
			keys: []gitprov.Key{
				gitlabKey(key(73, "alex@workstation", demoRSALine, now.AddDate(-5, 0, 0)), "auth", now.AddDate(0, 0, -2), time.Time{}),
				gitlabKey(key(74, "Laptop (auth + signing)", demoForeign["grafana"], now.AddDate(-1, 0, 0)), "auth_and_signing", now.AddDate(0, -3, 0), now.AddDate(1, 0, 0)),
			},
			verifyFailures: 1,
			nextID:         100,
		},
		{
			acc:    accounts.Account{ID: "de30000000000003", Provider: accounts.Bitbucket, Name: "Bitbucket", Username: "alex@example.com", CreatedAt: now.AddDate(0, 0, -20)},
			token:  secrets.LocationNone,
			login:  "alex-bb",
			nextID: 1,
		},
	}
}

func (d *demoBackend) accountLocked(id string) (*demoAccount, error) {
	for _, a := range d.accounts {
		if a.acc.ID == id {
			return a, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", accounts.ErrNotFound, id)
}

func demoAccountView(a *demoAccount) AccountView {
	v := AccountView{Account: a.acc, Token: a.token}
	if a.acc.Provider.IsCloud() {
		return v
	}
	if ep, err := gitprov.SSHEndpointOf(a.acc); err == nil {
		v.SSHEndpoint = ep.String()
	}
	return v
}

func (d *demoBackend) listAccounts() ([]AccountView, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]AccountView, 0, len(d.accounts))
	for _, a := range d.accounts {
		out = append(out, demoAccountView(a))
	}
	return out, nil
}

func (d *demoBackend) saveAccount(in AccountInput) (AccountView, error) {
	acc, err := accounts.Normalize(in.Account)
	if err != nil {
		return AccountView{}, err
	}
	// The demo checks the credentials like the real backend, then drops
	// them.
	secret, err := secretValue(acc.Provider, in)
	if err != nil {
		return AccountView{}, err
	}
	if acc.ID == "" && secret == "" {
		return AccountView{}, errors.New("enter the API token")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if acc.ID == "" {
		acc.ID = fmt.Sprintf("de31%012x", time.Now().UnixNano()&0xffffffffffff)
		acc.CreatedAt = time.Now().UTC().Truncate(time.Second)
		a := &demoAccount{acc: acc, token: secrets.LocationStore, login: "alex-demo", nextID: 1}
		d.accounts = append(d.accounts, a)
		return demoAccountView(a), nil
	}
	a, err := d.accountLocked(acc.ID)
	if err != nil {
		return AccountView{}, err
	}
	if a.acc.Provider != acc.Provider {
		return AccountView{}, errors.New("the provider of an account cannot be changed; add a new account instead")
	}
	if accounts.TokenTargetChanged(a.acc, acc) {
		if secret == "" {
			return AccountView{}, accounts.ErrTokenRequired
		}
		a.token = secrets.LocationNone
	}
	acc.CreatedAt = a.acc.CreatedAt
	a.acc = acc
	if secret != "" {
		a.token = secrets.LocationStore // the demo drops the token itself
	}
	return demoAccountView(a), nil
}

func (d *demoBackend) deleteAccount(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.accounts = slices.DeleteFunc(d.accounts, func(a *demoAccount) bool { return a.acc.ID == id })
	return nil
}

func (d *demoBackend) demoProvider(id string) (*demoProvider, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, err := d.accountLocked(id)
	if err != nil {
		return nil, err
	}
	if a.token == secrets.LocationNone {
		return nil, fmt.Errorf("no token is stored for %s; enter it in Settings › Accounts", a.acc.Label())
	}
	ep, _ := gitprov.SSHEndpointOf(a.acc)
	return &demoProvider{d: d, id: id, ep: ep}, nil
}

func (d *demoBackend) checkAccount(ctx context.Context, id string) (AccountCheck, error) {
	d.mu.Lock()
	a, err := d.accountLocked(id)
	isCloud := err == nil && a.acc.Provider.IsCloud()
	d.mu.Unlock()
	if isCloud {
		return d.checkCloudAccount(ctx, id)
	}
	p, err := d.demoProvider(id)
	if err != nil {
		return AccountCheck{}, err
	}
	login, err := p.Identity(ctx)
	return AccountCheck{Login: login}, err
}

func (d *demoBackend) accountKeys(ctx context.Context) ([]AccountKeyList, error) {
	d.mu.Lock()
	ids := make([]string, len(d.accounts))
	isCloud := map[string]bool{}
	for i, a := range d.accounts {
		ids[i] = a.acc.ID
		isCloud[a.acc.ID] = a.acc.Provider.IsCloud()
	}
	d.mu.Unlock()
	if err := pause(ctx, 300, 600); err != nil {
		return nil, err
	}
	out := make([]AccountKeyList, len(ids))
	for i, id := range ids {
		out[i].AccountID = id
		if isCloud[id] {
			ks, err := d.demoCloudKeys(id)
			if err != nil {
				out[i].Error = err.Error()
				continue
			}
			out[i].Keys = core.CloudKeysAsGit(ks)
			continue
		}
		p, err := d.demoProvider(id)
		if err != nil {
			out[i].Error = err.Error()
			continue
		}
		out[i].Keys = p.keys()
	}
	d.mu.Lock()
	d.annotateKeysLocked(out)
	d.mu.Unlock()
	return out, nil
}

// annotateKeysLocked classifies the listed keys against the demo's local
// keys (and staged keys) and its rotations, as the real backend does
// against ~/.ssh and the job store.
func (d *demoBackend) annotateKeysLocked(lists []AccountKeyList) {
	cls := core.NewKeyClassifier(d.liveKeysLocked(), d.jobListLocked())
	for i := range lists {
		if lists[i].Error != "" || len(lists[i].Keys) == 0 {
			continue
		}
		lists[i].Matches = map[string]core.KeyMatch{}
		for _, k := range lists[i].Keys {
			if k.Fingerprint != "" {
				lists[i].Matches[k.Fingerprint] = cls.Classify(k.Fingerprint)
			}
		}
	}
}

// liveKeysLocked returns the demo's local keys plus the staged keys of
// unfinished rotations.
func (d *demoBackend) liveKeysLocked() []keys.LocalKey {
	out := slices.Clone(d.keys)
	for _, k := range d.staged {
		out = append(out, k)
	}
	return out
}

func (d *demoBackend) jobListLocked() []*rotation.Job {
	out := make([]*rotation.Job, 0, len(d.jobs))
	for _, j := range d.jobs {
		out = append(out, j)
	}
	return out
}

func (d *demoBackend) removeAccountKey(ctx context.Context, accountID, keyID, fingerprint string) (gitprov.Removal, error) {
	rem := gitprov.Removal{KeyID: keyID, Fingerprint: fingerprint}
	d.mu.Lock()
	a, err := d.accountLocked(accountID)
	if err != nil {
		d.mu.Unlock()
		return rem, err
	}
	acc := a.acc
	d.mu.Unlock()
	if acc.Provider.IsCloud() {
		return rem, fmt.Errorf("%s is a cloud account; rossh removes keys only from Git hosting accounts", acc.Label())
	}
	p, err := d.demoProvider(accountID)
	if err != nil {
		return rem, err
	}
	rem, err = gitprov.RemoveKey(ctx, p, gitprov.RemoveRequest{
		KeyID:       keyID,
		Fingerprint: fingerprint,
		Live: func(fp string) (string, bool, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			for _, k := range d.liveKeysLocked() {
				if k.Fingerprint == fp {
					return k.PrivatePath, true, nil
				}
			}
			return "", false, nil
		},
	})
	d.mu.Lock()
	d.removals = append(d.removals, accounts.KeyRemoval{
		ID:          fmt.Sprintf("de32%012x", time.Now().UnixNano()&0xffffffffffff),
		At:          time.Now().UTC().Truncate(time.Second),
		AccountID:   acc.ID,
		AccountName: acc.Label(),
		Provider:    acc.Provider,
		KeyID:       rem.KeyID,
		KeyTitle:    rem.Title,
		Fingerprint: rem.Fingerprint,
		Outcome:     string(rem.Outcome),
		Error:       rem.Error,
	})
	d.mu.Unlock()
	return rem, err
}

func (d *demoBackend) keyRemovals() ([]accounts.KeyRemoval, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := slices.Clone(d.removals)
	slices.Reverse(out)
	return out, nil
}

func (d *demoBackend) replaceOnAccount(ctx context.Context, jobID, accountID string) (gitprov.Replacement, error) {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return gitprov.Replacement{}, err
	}
	defer d.untrack(jobID)
	if err := rotation.CheckGitSync(j); err != nil {
		d.mu.Unlock()
		return gitprov.Replacement{}, err
	}
	a, err := d.accountLocked(accountID)
	if err != nil {
		d.mu.Unlock()
		return gitprov.Replacement{}, err
	}
	if a.acc.Provider.IsCloud() {
		d.mu.Unlock()
		return gitprov.Replacement{}, fmt.Errorf("%s is a cloud account; use Replace on cloud account", a.acc.Label())
	}
	acc := a.acc
	oldFP, newLine := j.OldKey.Fingerprint, j.NewAuthorizedLine
	d.mu.Unlock()

	p, err := d.demoProvider(accountID)
	if err != nil {
		return gitprov.Replacement{}, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(newLine))
	if err != nil {
		return gitprov.Replacement{}, err
	}
	return gitprov.Replace(ctx, p, &demoVerifier{d: d, id: accountID}, gitprov.ReplaceRequest{
		Account:        acc,
		OldFingerprint: oldFP,
		NewPublicKey:   newLine,
		NewSigner:      demoSigner{pub},
		VerifyDelays:   []time.Duration{},
		Record: func(rec gitprov.Replacement) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			j, ok := d.jobs[jobID]
			if !ok {
				return fmt.Errorf("job %s not found", jobID)
			}
			i := slices.IndexFunc(j.GitReplacements, func(r gitprov.Replacement) bool { return r.AccountID == rec.AccountID })
			if i >= 0 {
				j.GitReplacements[i] = rec
			} else {
				j.GitReplacements = append(j.GitReplacements, rec)
			}
			d.emitJobLocked(j)
			return nil
		},
	})
}

// demoProvider is a gitprov.Provider over a demo account's in-memory keys,
// with realistic delays.
type demoProvider struct {
	d  *demoBackend
	id string
	ep gitprov.Endpoint
}

func (p *demoProvider) with(f func(a *demoAccount) error) error {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	a, err := p.d.accountLocked(p.id)
	if err != nil {
		return err
	}
	return f(a)
}

func (p *demoProvider) keys() []gitprov.Key {
	var out []gitprov.Key
	p.with(func(a *demoAccount) error {
		out = slices.Clone(a.keys)
		return nil
	})
	return out
}

func (p *demoProvider) SSHEndpoint() gitprov.Endpoint { return p.ep }

func (p *demoProvider) Identity(ctx context.Context) (string, error) {
	if err := pause(ctx, 300, 700); err != nil {
		return "", err
	}
	var login string
	err := p.with(func(a *demoAccount) error { login = a.login; return nil })
	return login, err
}

func (p *demoProvider) ListKeys(ctx context.Context) ([]gitprov.Key, error) {
	if err := pause(ctx, 300, 600); err != nil {
		return nil, err
	}
	return p.keys(), nil
}

func (p *demoProvider) AddKey(ctx context.Context, title, publicKey string) (gitprov.Key, error) {
	if err := pause(ctx, 400, 800); err != nil {
		return gitprov.Key{}, err
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return gitprov.Key{}, err
	}
	var k gitprov.Key
	err = p.with(func(a *demoAccount) error {
		a.nextID++
		k = gitprov.WithType(gitprov.Key{
			ID: strconv.Itoa(a.nextID), Title: title, Fingerprint: ssh.FingerprintSHA256(pub),
			PublicKey: string(ssh.MarshalAuthorizedKey(pub)[:len(ssh.MarshalAuthorizedKey(pub))-1]), CreatedAt: time.Now().UTC(),
		})
		a.keys = append(a.keys, k)
		return nil
	})
	return k, err
}

func (p *demoProvider) DeleteKey(ctx context.Context, id string) error {
	if err := pause(ctx, 300, 600); err != nil {
		return err
	}
	return p.with(func(a *demoAccount) error {
		n := len(a.keys)
		a.keys = slices.DeleteFunc(a.keys, func(k gitprov.Key) bool { return k.ID == id })
		if len(a.keys) == n {
			return &gitprov.APIError{Provider: a.acc.Provider, Status: http.StatusNotFound, Message: "Not Found"}
		}
		return nil
	})
}

// demoVerifier pretends to log in to the provider with the new key.
type demoVerifier struct {
	d  *demoBackend
	id string
}

func (v *demoVerifier) VerifyKey(ctx context.Context, ep gitprov.Endpoint, _ ssh.Signer) error {
	if err := pause(ctx, 700, 1200); err != nil {
		return err
	}
	v.d.mu.Lock()
	defer v.d.mu.Unlock()
	a, err := v.d.accountLocked(v.id)
	if err != nil {
		return err
	}
	if a.verifyFailures > 0 {
		a.verifyFailures--
		return fmt.Errorf("ssh %s: no response within 20s: i/o timeout", ep)
	}
	return nil
}

// demoSigner stands for the new key in demo mode, where no private key
// exists. The demo verifier never signs with it.
type demoSigner struct{ pub ssh.PublicKey }

func (s demoSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s demoSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) {
	return nil, errors.New("demo keys cannot sign")
}
