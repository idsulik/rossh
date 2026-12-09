package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/secrets"
)

// AccountView is a Git hosting or cloud account as the frontend shows it.
// It never holds the token or any other credential.
type AccountView = core.AccountView

// AccountInput adds or edits an account.
type AccountInput struct {
	// Account is the account; an empty ID adds a new one.
	Account accounts.Account `json:"account"`
	// Token is the API token (for AWS, the secret access key). It is
	// required for a new account; when editing, empty keeps the stored
	// token. It goes to the OS secret store (or memory) only and is never
	// returned.
	Token string `json:"token"`
	// AccessKeyID is the AWS access key ID that goes with Token. Like the
	// secret, it is kept only in the OS secret store.
	AccessKeyID string `json:"accessKeyId"`
}

// AccountCheck is the result of checking an account's token.
type AccountCheck struct {
	// Login is the user name the token belongs to (Git hosting accounts).
	Login string `json:"login"`
	// Detail describes what the credentials reach (cloud accounts), such
	// as "3 SSH keys in the project".
	Detail string `json:"detail"`
}

// AccountKeyList lists the SSH authentication keys of one account.
type AccountKeyList = core.AccountKeyList

// maxTokenLength bounds an API token.
const maxTokenLength = 4096

// checkToken trims a token and rejects one that cannot be a token.
func checkToken(token string) (string, error) {
	token = strings.TrimSpace(token)
	if len(token) > maxTokenLength {
		return "", errors.New("the token is too long")
	}
	for _, r := range token {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", errors.New("the token must not contain spaces or line breaks")
		}
	}
	return token, nil
}

// ListAccounts returns the Git hosting and cloud accounts configured in
// rossh.
func (a *App) ListAccounts() ([]AccountView, error) {
	b, _, err := a.backend()
	if err != nil {
		return []AccountView{}, err
	}
	vs, err := b.listAccounts()
	return nonNil(vs), err
}

// SaveAccount adds an account (empty ID) or edits one, and stores its
// token in the OS secret store (or, if there is none, in memory until rossh
// quits). Nothing is sent to the provider; use CheckAccount for that. An
// edit that changes the base URL or the Bitbucket account email needs a new
// token (accounts.ErrTokenRequired); the old one is deleted.
func (a *App) SaveAccount(in AccountInput) (AccountView, error) {
	b, _, err := a.backend()
	if err != nil {
		return AccountView{}, err
	}
	tok, err := checkToken(in.Token)
	if err != nil {
		return AccountView{}, err
	}
	in.Token = tok
	in.AccessKeyID = strings.TrimSpace(in.AccessKeyID)
	if len(in.AccessKeyID) > maxTokenLength {
		return AccountView{}, errors.New("the access key ID is too long")
	}
	if in.Account.ID == "" && in.Token == "" {
		if in.Account.Provider == accounts.AWS {
			return AccountView{}, errors.New("enter the access key ID and the secret access key")
		}
		return AccountView{}, errors.New("enter the API token")
	}
	return b.saveAccount(in)
}

// DeleteAccount removes an account and its token (and, for a cloud
// account, its discovered hosts). Keys on the provider are not changed.
func (a *App) DeleteAccount(id string) error {
	b, _, err := a.backend()
	if err != nil {
		return err
	}
	return b.deleteAccount(id)
}

// CheckAccount asks the provider who the account's token belongs to (Git
// hosting) or checks the credentials with a read-only call (cloud).
func (a *App) CheckAccount(id string) (AccountCheck, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return AccountCheck{}, err
	}
	return b.checkAccount(ctx, id)
}

// AccountKeys lists the SSH keys of every account, so the frontend can show
// which accounts hold each local key. An account that cannot be listed
// carries an error instead of failing the call.
func (a *App) AccountKeys() ([]AccountKeyList, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return []AccountKeyList{}, err
	}
	ls, err := b.accountKeys(ctx)
	for i := range ls {
		ls[i].Keys = nonNil(ls[i].Keys)
	}
	return nonNil(ls), err
}

// ReplaceOnAccount replaces the old key of a finished rotation with the new
// one on a Git hosting account: it adds the new key, verifies it with an
// SSH login to the provider, and only then deletes the old key. If the
// verification fails, both keys stay and the result is Partial. The
// outcome is recorded in the job (EventJobUpdate) and returned.
func (a *App) ReplaceOnAccount(jobID, accountID string) (gitprov.Replacement, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return gitprov.Replacement{}, err
	}
	return b.replaceOnAccount(ctx, jobID, accountID)
}

// RemoveAccountKey removes one SSH key from a Git hosting account. The
// backend refuses a key that is one of the local keys in ~/.ssh and a
// GitLab key that is also used for signing, and deletes only after listing
// the account's keys again and finding keyID with the same fingerprint. A
// key that is already gone counts as removed (outcome "already_gone").
// Every attempt is recorded in the key removal history (KeyRemovals). The
// returned Removal is filled in even when the error is not nil.
func (a *App) RemoveAccountKey(accountID, keyID, fingerprint string) (gitprov.Removal, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return gitprov.Removal{}, err
	}
	return b.removeAccountKey(ctx, accountID, keyID, fingerprint)
}

// KeyRemovals returns the history of keys removed from Git hosting
// accounts, newest first.
func (a *App) KeyRemovals() ([]accounts.KeyRemoval, error) {
	b, _, err := a.backend()
	if err != nil {
		return []accounts.KeyRemoval{}, err
	}
	rs, err := b.keyRemovals()
	return nonNil(rs), err
}

// TokenPageURL returns the provider page where a token of the given type
// is created, prefilled where the provider supports it (see
// gitprov.TokenPageURL). baseURL is the account's base URL as entered
// (empty for the public service). Nothing is contacted.
func (a *App) TokenPageURL(provider accounts.Provider, baseURL string, tokenType gitprov.TokenType) (string, error) {
	return gitprov.TokenPageURL(provider, baseURL, tokenType)
}

// OpenTokenPage opens the page of TokenPageURL in the system browser and
// returns its URL, also when opening fails (the frontend then shows it).
// In demo mode too: it is only a link.
func (a *App) OpenTokenPage(provider accounts.Provider, baseURL string, tokenType gitprov.TokenType) (string, error) {
	u, err := gitprov.TokenPageURL(provider, baseURL, tokenType)
	if err != nil {
		return "", err
	}
	open := a.openURL
	if open == nil {
		open = wailsOpenURL
	}
	if err := open(u); err != nil {
		return u, fmt.Errorf("the browser could not be opened: %w", err)
	}
	return u, nil
}

// wailsOpenURL opens u in the system browser through the running Wails
// application.
func wailsOpenURL(u string) error {
	app := application.Get()
	if app == nil || app.Browser == nil {
		return errors.New("rossh is still starting")
	}
	return app.Browser.OpenURL(u)
}

// ---- real backend ----

// secretValue is what an account input puts in the secret store: the
// token, or a cloud account's encoded credentials; "" keeps the stored one.
func secretValue(p accounts.Provider, in AccountInput) (string, error) {
	if p.IsCloud() {
		return encodeCloudCredentials(p, in)
	}
	return in.Token, nil
}

func (r *realBackend) listAccounts() ([]AccountView, error) {
	return r.ListAccounts()
}

func (r *realBackend) saveAccount(in AccountInput) (AccountView, error) {
	isNew := in.Account.ID == ""
	next, err := accounts.Normalize(in.Account)
	if err != nil {
		return AccountView{}, err
	}
	secret, err := secretValue(next.Provider, in)
	if err != nil {
		return AccountView{}, err
	}
	if isNew && secret == "" {
		return AccountView{}, errors.New("enter the API token")
	}
	if !isNew {
		prev, err := r.Accounts.Get(next.ID)
		if err != nil {
			return AccountView{}, err
		}
		if prev.Provider != next.Provider {
			return AccountView{}, errors.New("the provider of an account cannot be changed; add a new account instead")
		}
		if accounts.TokenTargetChanged(prev, next) {
			// The stored token belongs to the old address (or user). It
			// must never be sent to the new one: require a new token and
			// delete the old one before anything else changes, so that it
			// cannot linger in the secret store under this account.
			if secret == "" {
				return AccountView{}, accounts.ErrTokenRequired
			}
			if err := r.Secrets.Delete(prev.SecretKey()); err != nil {
				return AccountView{}, fmt.Errorf("the old token could not be deleted from the system secret store, so the account was not changed: %w", err)
			}
		}
	}
	acc, err := r.Accounts.Save(in.Account, time.Now())
	if err != nil {
		return AccountView{}, err
	}
	if secret != "" {
		if _, err := r.Secrets.Set(acc.SecretKey(), secret); err != nil {
			if isNew {
				_ = r.Accounts.Delete(acc.ID)
			}
			return AccountView{}, err
		}
	}
	return r.AccountView(acc), nil
}

func (r *realBackend) deleteAccount(id string) error {
	acc, err := r.Accounts.Get(id)
	if errors.Is(err, accounts.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	serr := r.Secrets.Delete(acc.SecretKey())
	if err := r.Accounts.Delete(id); err != nil {
		return err
	}
	if acc.Provider.IsCloud() {
		// The VMs go with the account; a failure only leaves a stale
		// cache entry, which no longer shows (its account is gone).
		_ = r.CloudHosts.Delete(id)
	}
	if serr != nil {
		return fmt.Errorf("the account was removed, but its token could not be deleted from the system secret store; delete the %q entry %q there yourself", secrets.Service, acc.SecretKey())
	}
	return nil
}

func (r *realBackend) checkAccount(ctx context.Context, id string) (AccountCheck, error) {
	acc, err := r.Accounts.Get(id)
	if err != nil {
		return AccountCheck{}, err
	}
	if acc.Provider.IsCloud() {
		p, creds, err := r.CloudProvider(acc)
		if err != nil {
			return AccountCheck{}, err
		}
		detail, err := p.Check(ctx)
		if err != nil {
			return AccountCheck{}, errors.New(secrets.Redact(err.Error(), creds.Secrets()...))
		}
		return AccountCheck{Detail: detail}, nil
	}
	p, token, err := r.Provider(acc)
	if err != nil {
		return AccountCheck{}, err
	}
	login, err := p.Identity(ctx)
	if err != nil {
		return AccountCheck{}, errors.New(secrets.Redact(err.Error(), token))
	}
	return AccountCheck{Login: login}, nil
}

func (r *realBackend) accountKeys(ctx context.Context) ([]AccountKeyList, error) {
	return r.AccountKeys(ctx)
}

func (r *realBackend) removeAccountKey(ctx context.Context, accountID, keyID, fingerprint string) (gitprov.Removal, error) {
	return r.RemoveAccountKey(ctx, accountID, keyID, fingerprint)
}

func (r *realBackend) keyRemovals() ([]accounts.KeyRemoval, error) {
	return r.KeyRemovals()
}

func (r *realBackend) replaceOnAccount(ctx context.Context, jobID, accountID string) (gitprov.Replacement, error) {
	var rec gitprov.Replacement
	err := r.run(jobID, func() error {
		var err error
		rec, err = r.ReplaceOnAccount(ctx, jobID, accountID)
		return err
	})
	return rec, err
}
