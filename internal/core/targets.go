package core

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
)

// accountBackend opens the accounts of rossh for the rotation engine (see
// rotation.AccountBackend), with their tokens from the secret store.
type accountBackend struct{ c *Core }

// AccountBackend returns the accounts of rossh as the rotation engine uses
// them.
func (c *Core) AccountBackend() rotation.AccountBackend { return accountBackend{c} }

func (b accountBackend) List() ([]accounts.Account, error) {
	return b.c.Accounts.List()
}

func (b accountBackend) Open(_ context.Context, accountID string) (*rotation.AccountClient, error) {
	c := b.c
	acc, err := c.Accounts.Get(accountID)
	if err != nil {
		return nil, err
	}
	if acc.Provider.IsCloud() {
		p, creds, err := c.CloudProvider(acc)
		if err != nil {
			return nil, err
		}
		list := creds.Secrets()
		return &rotation.AccountClient{Account: acc, Cloud: p, Redact: func(s string) string { return secrets.Redact(s, list...) }}, nil
	}
	p, token, err := c.Provider(acc)
	if err != nil {
		return nil, err
	}
	v := c.GitVerifier
	if v == nil {
		inv, err := c.Inventory()
		if err != nil {
			return nil, err
		}
		v = &gitprov.SSHVerifier{Dialer: c.Dialer(inv), Resolve: inv.Resolve}
	}
	return &rotation.AccountClient{Account: acc, Git: p, Verifier: v, Redact: func(s string) string { return secrets.Redact(s, token) }}, nil
}

// RotationAccounts lists every account and describes it as a target of a
// rotation of the local key at keyPath (see rotation.AccountPlan): an
// account whose fresh listing holds the key is selectable, and selected by
// default; an account whose listing failed is reported with the reason,
// never as not holding the key. Only the providers' key lists are read;
// nothing is changed.
func (c *Core) RotationAccounts(ctx context.Context, keyPath string) ([]rotation.AccountPlan, error) {
	fp, err := c.localFingerprint(keyPath)
	if err != nil {
		return nil, err
	}
	inv, err := c.Inventory()
	if err != nil {
		return nil, err
	}
	listings, err := c.Engine(inv).ListAccounts(ctx)
	if err != nil {
		return nil, err
	}
	return rotation.PlanAccounts(listings, fp, nil, time.Now()), nil
}

// localFingerprint returns the fingerprint of the local key at path.
func (c *Core) localFingerprint(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve key path: %w", err)
	}
	ks, err := c.ListKeys()
	if err != nil {
		return "", err
	}
	for _, k := range ks {
		if filepath.Clean(k.PrivatePath) == abs {
			if k.Fingerprint == "" {
				return "", fmt.Errorf("the public key of %s cannot be read", abs)
			}
			return k.Fingerprint, nil
		}
	}
	return "", fmt.Errorf("%s is not a private key in %s", abs, c.SSHDir)
}
