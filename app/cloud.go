package app

import (
	"context"
	"strings"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/core"
)

// CloudStatus is the outcome of the last VM discovery of one cloud
// account.
type CloudStatus = core.CloudStatus

// DiscoverCloudHosts lists the running VMs of every cloud account and
// keeps them as inventory hosts (source "cloud"). Without cloud accounts it
// returns at once and contacts nothing. An account that cannot be listed
// keeps the VMs of its previous discovery and carries an error.
func (a *App) DiscoverCloudHosts() ([]CloudStatus, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return []CloudStatus{}, err
	}
	st, err := b.discoverCloud(ctx)
	return nonNil(st), err
}

// CloudDiscoveries returns the outcome of the last discovery of each cloud
// account, without contacting any provider.
func (a *App) CloudDiscoveries() ([]CloudStatus, error) {
	b, _, err := a.backend()
	if err != nil {
		return []CloudStatus{}, err
	}
	st, err := b.cloudDiscoveries()
	return nonNil(st), err
}

// ReplaceOnCloudAccount replaces the old key of a finished rotation with
// the new one in a cloud account's SSH key list. On AWS, in every scanned
// region that holds the old key pair, the pair is deleted and the new key
// imported under the same name (a retry imports where an earlier run
// deleted without importing). On Hetzner and DigitalOcean the new key is
// added before the old one is deleted. This only affects VMs created
// later; running VMs are not touched and nothing can be verified. The
// outcome is recorded in the job (EventJobUpdate) and returned.
func (a *App) ReplaceOnCloudAccount(jobID, accountID string) (cloud.Replacement, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return cloud.Replacement{}, err
	}
	return b.replaceOnCloudAccount(ctx, jobID, accountID)
}

// ---- real backend ----

func (r *realBackend) discoverCloud(ctx context.Context) ([]CloudStatus, error) {
	return r.DiscoverCloud(ctx)
}

func (r *realBackend) cloudDiscoveries() ([]CloudStatus, error) {
	return r.CloudDiscoveries()
}

func (r *realBackend) replaceOnCloudAccount(ctx context.Context, jobID, accountID string) (cloud.Replacement, error) {
	var rec cloud.Replacement
	err := r.run(jobID, func() error {
		var err error
		rec, err = r.ReplaceOnCloudAccount(ctx, jobID, accountID)
		return err
	})
	return rec, err
}

// encodeCloudCredentials builds the secret store value of a cloud account
// from the input: the token, or the AWS access key ID and secret. It
// returns "" when no new credentials were entered.
func encodeCloudCredentials(p accounts.Provider, in AccountInput) (string, error) {
	if p == accounts.AWS {
		id := strings.TrimSpace(in.AccessKeyID)
		if id == "" && in.Token == "" {
			return "", nil
		}
		return cloud.EncodeCredentials(p, cloud.Credentials{AccessKeyID: id, SecretAccessKey: in.Token})
	}
	if in.Token == "" {
		return "", nil
	}
	return cloud.EncodeCredentials(p, cloud.Credentials{Token: in.Token})
}
