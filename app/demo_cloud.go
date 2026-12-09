package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
)

// Demo cloud accounts: fictional, in memory, never contacting a provider or
// the secret store.
//
// Scripted behavior:
//   - "Hetzner production" holds the id_ed25519 that the finished rotation
//     replaced, so that rotation offers to replace it there. Its VM "db"
//     has the address of the config host db-1, which is shown once, tagged
//     "also in Hetzner production".
//   - "DigitalOcean" fails its first key listing, so it shows as not
//     checked until "Check again".
//   - "AWS" scans eu-west-1 and us-east-1; both hold the old id_ed25519 as
//     a key pair, and discovery in us-east-1 fails once. The first import
//     in us-east-1 fails after the old pair was deleted, so the account
//     ends Failed for that region; Retry only imports.

// demoCloudSeed describes one demo cloud account.
type demoCloudSeed struct {
	acc  accounts.Account
	vms  []cloud.VM
	keys []cloud.Key
	// listFailures is how many key listings fail before one succeeds;
	// discoverFailures likewise for the VM listing.
	listFailures     int
	discoverFailures int
	importFailures   int
}

func (d *demoBackend) seedCloud() {
	now := time.Now().UTC().Truncate(time.Second)
	key := func(id, name, region, line string, created time.Time) cloud.Key {
		pub, _, _, fp := demoParseLine(line)
		return cloud.Key{ID: id, Name: name, Region: region, PublicKey: demoMarshal(pub), Fingerprint: fp, CreatedAt: created}
	}
	seeds := []demoCloudSeed{
		{
			acc: accounts.Account{ID: "de40000000000001", Provider: accounts.Hetzner, Name: "Hetzner production", CreatedAt: now.AddDate(0, -3, 0)},
			vms: []cloud.VM{
				{ID: "48211907", Name: "web-3", Region: "fsn1", IPv4: "198.51.100.21", IPv6: "2001:db8:21::1"},
				{ID: "48211908", Name: "worker-1", Region: "nbg1", IPv4: "198.51.100.22", IPv6: "2001:db8:22::1"},
				{ID: "39004417", Name: "db", Region: "fsn1", IPv4: "203.0.113.40"},
			},
			keys: []cloud.Key{
				key("2210931", "alex@workstation", "", demoOldEd25519Line, now.AddDate(-3, 0, 0)),
				key("2210932", "MacBook Pro 2019", "", demoRSALine, now.AddDate(-5, -4, 0)),
				key("3301877", "ci", "", demoForeign["deploy-bot"], now.AddDate(-1, -2, 0)),
			},
		},
		{
			acc: accounts.Account{ID: "de40000000000002", Provider: accounts.DigitalOcean, Name: "DigitalOcean", CreatedAt: now.AddDate(0, -1, -4)},
			vms: []cloud.VM{
				{ID: "401229871", Name: "blog", Region: "ams3", IPv4: "198.51.100.40"},
				{ID: "401229902", Name: "vpn", Region: "fra1", IPv4: "198.51.100.41"},
			},
			keys: []cloud.Key{
				key("39120044", "MacBook", "", demoRSALine, now.AddDate(-4, 0, 0)),
			},
			listFailures: 1,
		},
		{
			acc: accounts.Account{ID: "de40000000000003", Provider: accounts.AWS, Name: "AWS", Regions: []string{"eu-west-1", "us-east-1"}, CreatedAt: now.AddDate(0, 0, -12)},
			vms: []cloud.VM{
				{ID: "i-0a1b2c3d4e5f60718", Name: "api-eu", Region: "eu-west-1", IPv4: "198.51.100.60"},
				{ID: "i-0f9e8d7c6b5a40312", Name: "batch", Region: "us-east-1", IPv4: "198.51.100.61"},
			},
			keys: []cloud.Key{
				key("key-0d4c2f1e8a7b6c501", "workstation", "eu-west-1", demoOldEd25519Line, now.AddDate(-2, -6, 0)),
				key("key-03e1a9b7c5d2f4602", "deploy", "eu-west-1", demoRSALine, now.AddDate(-4, -1, 0)),
				key("key-07b2d4f6a8c0e1703", "workstation", "us-east-1", demoOldEd25519Line, now.AddDate(-2, -6, 0)),
			},
			discoverFailures: 1,
			importFailures:   1,
		},
	}
	for i, s := range seeds {
		d.accounts = append(d.accounts, &demoAccount{
			acc:              s.acc,
			token:            secrets.LocationStore,
			cloudKeys:        s.keys,
			vms:              s.vms,
			discoveredAt:     now.Add(-time.Duration(3+i) * time.Minute),
			listFailures:     s.listFailures,
			discoverFailures: s.discoverFailures,
			importFailures:   s.importFailures,
			nextID:           1000,
		})
	}

	// The VMs that are not config hosts become demo servers.
	var rsa, ed keys.LocalKey
	for _, k := range d.keys {
		if k.Type == keys.KeyEd25519 {
			ed = k
		} else {
			rsa = k
		}
	}
	for _, h := range d.cloudHostsLocked() {
		dh := &demoHost{
			host:       h,
			hostKeyFP:  demoHostKeyFP(h.Alias),
			known:      true,
			authorized: map[string]string{rsa.Fingerprint: rsa.AuthorizedLine},
			lineIndex:  0,
		}
		switch h.Cloud.VMName {
		case "web-3", "api-eu":
			dh.authorized[ed.Fingerprint] = ed.AuthorizedLine
			dh.authorized[demoForeignFP("deploy-bot")] = demoForeign["deploy-bot"]
		case "batch":
			// Never connected to before: its host key is not known yet.
			dh.known = false
		}
		d.hosts = append(d.hosts, dh)
	}
}

// demoMarshal formats a public key as "<type> <base64>".
func demoMarshal(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// cloudHostsLocked returns the cloud hosts of the demo accounts' VMs that
// are not already config or manual hosts.
func (d *demoBackend) cloudHostsLocked() []inventory.Host {
	var ds []inventory.CloudDiscovery
	var accs []accounts.Account
	for _, a := range d.accounts {
		accs = append(accs, a.acc)
		if a.acc.Provider.IsCloud() {
			ds = append(ds, inventory.CloudDiscovery{AccountID: a.acc.ID, DiscoveredAt: a.discoveredAt, VMs: a.vms})
		}
	}
	var base []inventory.Host
	for _, dh := range d.hosts {
		if dh.host.Source != inventory.SourceCloud {
			base = append(base, dh.host)
		}
	}
	var out []inventory.Host
	for _, h := range inventory.MergeCloud(base, inventory.CloudHosts(ds, accs)) {
		if h.Source == inventory.SourceCloud {
			out = append(out, h)
		}
	}
	return out
}

// alsoInLocked returns, by host ID, the cloud VMs that are config or
// manual hosts.
func (d *demoBackend) alsoInLocked() map[string][]inventory.CloudRef {
	var ds []inventory.CloudDiscovery
	var accs []accounts.Account
	for _, a := range d.accounts {
		accs = append(accs, a.acc)
		if a.acc.Provider.IsCloud() {
			ds = append(ds, inventory.CloudDiscovery{AccountID: a.acc.ID, VMs: a.vms})
		}
	}
	var base []inventory.Host
	for _, dh := range d.hosts {
		if dh.host.Source != inventory.SourceCloud {
			h := dh.host
			h.AlsoIn = nil
			base = append(base, h)
		}
	}
	out := map[string][]inventory.CloudRef{}
	for _, h := range inventory.MergeCloud(base, inventory.CloudHosts(ds, accs)) {
		if len(h.AlsoIn) > 0 {
			out[h.ID] = h.AlsoIn
		}
	}
	return out
}

func (d *demoBackend) discoverCloud(ctx context.Context) ([]CloudStatus, error) {
	d.mu.Lock()
	var ids []string
	for _, a := range d.accounts {
		if a.acc.Provider.IsCloud() {
			ids = append(ids, a.acc.ID)
		}
	}
	d.mu.Unlock()
	if len(ids) == 0 {
		return nil, nil
	}
	if err := pause(ctx, 600, 1200); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []CloudStatus
	for _, id := range ids {
		a, err := d.accountLocked(id)
		if err != nil {
			continue
		}
		a.discoveredAt = time.Now().UTC().Truncate(time.Second)
		a.discoverErr = ""
		switch {
		case a.token == secrets.LocationNone:
			a.discoverErr = fmt.Sprintf("no credentials are stored for %s; enter them in Settings › Accounts", a.acc.Label())
		case a.discoverFailures > 0:
			a.discoverFailures--
			a.discoverErr = "some regions could not be listed: us-east-1: answered RequestLimitExceeded: Request limit exceeded. (AWS rate limit reached; try again later)"
		}
		out = append(out, CloudStatus{AccountID: id, DiscoveredAt: a.discoveredAt, VMs: len(a.vms), Error: a.discoverErr})
	}
	return out, nil
}

func (d *demoBackend) cloudDiscoveries() ([]CloudStatus, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []CloudStatus
	for _, a := range d.accounts {
		if a.acc.Provider.IsCloud() && !a.discoveredAt.IsZero() {
			out = append(out, CloudStatus{AccountID: a.acc.ID, DiscoveredAt: a.discoveredAt, VMs: len(a.vms), Error: a.discoverErr})
		}
	}
	return out, nil
}

// demoCloudKeys lists a demo cloud account's keys for AccountKeys.
func (d *demoBackend) demoCloudKeys(id string) ([]cloud.Key, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, err := d.accountLocked(id)
	if err != nil {
		return nil, err
	}
	if a.token == secrets.LocationNone {
		return nil, fmt.Errorf("no credentials are stored for %s; enter them in Settings › Accounts", a.acc.Label())
	}
	if a.listFailures > 0 {
		a.listFailures--
		return nil, fmt.Errorf("%s answered 503 Service Unavailable: the service is temporarily unavailable", a.acc.Provider.Label())
	}
	return slices.Clone(a.cloudKeys), nil
}

func (d *demoBackend) checkCloudAccount(ctx context.Context, id string) (AccountCheck, error) {
	if err := pause(ctx, 300, 700); err != nil {
		return AccountCheck{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	a, err := d.accountLocked(id)
	if err != nil {
		return AccountCheck{}, err
	}
	if a.token == secrets.LocationNone {
		return AccountCheck{}, fmt.Errorf("no credentials are stored for %s; enter them in Settings › Accounts", a.acc.Label())
	}
	switch a.acc.Provider {
	case accounts.AWS:
		n := len(a.acc.Regions)
		if n == 0 {
			return AccountCheck{Detail: "17 enabled regions to scan"}, nil
		}
		return AccountCheck{Detail: fmt.Sprintf("%d region%s to scan", n, plural(n))}, nil
	case accounts.Hetzner:
		return AccountCheck{Detail: fmt.Sprintf("%d SSH key%s in the project", len(a.cloudKeys), plural(len(a.cloudKeys)))}, nil
	}
	return AccountCheck{Detail: fmt.Sprintf("%d SSH key%s in the account", len(a.cloudKeys), plural(len(a.cloudKeys)))}, nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func (d *demoBackend) replaceOnCloudAccount(ctx context.Context, jobID, accountID string) (cloud.Replacement, error) {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return cloud.Replacement{}, err
	}
	defer d.untrack(jobID)
	if err := rotation.CheckCloudSync(j); err != nil {
		d.mu.Unlock()
		return cloud.Replacement{}, err
	}
	a, err := d.accountLocked(accountID)
	if err != nil {
		d.mu.Unlock()
		return cloud.Replacement{}, err
	}
	if !a.acc.Provider.IsCloud() {
		d.mu.Unlock()
		return cloud.Replacement{}, fmt.Errorf("%s is not a cloud account", a.acc.Label())
	}
	if a.token == secrets.LocationNone {
		d.mu.Unlock()
		return cloud.Replacement{}, fmt.Errorf("no credentials are stored for %s; enter them in Settings › Accounts", a.acc.Label())
	}
	acc := a.acc
	oldFP, newLine := j.OldKey.Fingerprint, j.NewAuthorizedLine
	var previous *cloud.Replacement
	if prev, ok := j.CloudReplacement(accountID); ok {
		previous = &prev
	}
	d.mu.Unlock()

	return cloud.Replace(ctx, &demoCloudProvider{d: d, id: accountID}, cloud.ReplaceRequest{
		Account:        acc,
		Previous:       previous,
		OldFingerprint: oldFP,
		NewPublicKey:   newLine,
		Record: func(rec cloud.Replacement) error {
			d.mu.Lock()
			defer d.mu.Unlock()
			j, ok := d.jobs[jobID]
			if !ok {
				return fmt.Errorf("job %s not found", jobID)
			}
			i := slices.IndexFunc(j.CloudReplacements, func(r cloud.Replacement) bool { return r.AccountID == rec.AccountID })
			if i >= 0 {
				j.CloudReplacements[i] = rec
			} else {
				j.CloudReplacements = append(j.CloudReplacements, rec)
			}
			d.emitJobLocked(j)
			return nil
		},
	})
}

// demoCloudProvider is a cloud.Provider over a demo account's in-memory
// keys, with realistic delays.
type demoCloudProvider struct {
	d  *demoBackend
	id string
}

func (p *demoCloudProvider) with(f func(a *demoAccount) error) error {
	p.d.mu.Lock()
	defer p.d.mu.Unlock()
	a, err := p.d.accountLocked(p.id)
	if err != nil {
		return err
	}
	return f(a)
}

func (p *demoCloudProvider) Check(ctx context.Context) (string, error) {
	c, err := p.d.checkCloudAccount(ctx, p.id)
	return c.Detail, err
}

func (p *demoCloudProvider) ListVMs(ctx context.Context) ([]cloud.VM, error) {
	if err := pause(ctx, 300, 600); err != nil {
		return nil, err
	}
	var out []cloud.VM
	err := p.with(func(a *demoAccount) error { out = slices.Clone(a.vms); return nil })
	return out, err
}

func (p *demoCloudProvider) ListKeys(ctx context.Context) ([]cloud.Key, error) {
	if err := pause(ctx, 300, 600); err != nil {
		return nil, err
	}
	var out []cloud.Key
	err := p.with(func(a *demoAccount) error { out = slices.Clone(a.cloudKeys); return nil })
	return out, err
}

func (p *demoCloudProvider) ImportKey(ctx context.Context, region, name, publicKey string) (cloud.Key, error) {
	if err := pause(ctx, 400, 800); err != nil {
		return cloud.Key{}, err
	}
	pub, _, _, fp := demoParseLine(publicKey)
	var k cloud.Key
	err := p.with(func(a *demoAccount) error {
		if a.acc.Provider == accounts.AWS && region == "us-east-1" && a.importFailures > 0 {
			a.importFailures--
			return errors.New("AWS us-east-1 answered RequestLimitExceeded: Request limit exceeded. (AWS rate limit reached; try again later)")
		}
		// AWS (per region) and Hetzner need unique key names;
		// DigitalOcean allows duplicates.
		for _, x := range a.cloudKeys {
			if a.acc.Provider != accounts.DigitalOcean && x.Region == region && x.Name == name {
				return errors.New("a key with this name already exists")
			}
		}
		a.nextID++
		id := strconv.Itoa(a.nextID)
		if a.acc.Provider == accounts.AWS {
			id = fmt.Sprintf("key-0%016x", a.nextID)
		}
		k = cloud.Key{ID: id, Name: name, Region: region, PublicKey: demoMarshal(pub), Fingerprint: fp, CreatedAt: time.Now().UTC()}
		a.cloudKeys = append(a.cloudKeys, k)
		return nil
	})
	return k, err
}

func (p *demoCloudProvider) DeleteKey(ctx context.Context, k cloud.Key) error {
	if err := pause(ctx, 300, 600); err != nil {
		return err
	}
	return p.with(func(a *demoAccount) error {
		a.cloudKeys = slices.DeleteFunc(a.cloudKeys, func(x cloud.Key) bool { return x.ID == k.ID && x.Region == k.Region })
		return nil
	})
}
