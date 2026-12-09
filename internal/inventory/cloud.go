package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// CloudRef names the cloud account (and VM) a host was discovered in.
type CloudRef struct {
	AccountID   string            `json:"accountId"`
	Provider    accounts.Provider `json:"provider"`
	AccountName string            `json:"accountName"`
	VMID        string            `json:"vmId"`
	VMName      string            `json:"vmName"`
	Region      string            `json:"region"`
}

// CloudDiscovery is the outcome of the last discovery of one cloud
// account's VMs. It holds names and addresses only, never a credential.
type CloudDiscovery struct {
	AccountID    string    `json:"accountId"`
	DiscoveredAt time.Time `json:"discoveredAt"`
	// Error says why the VMs could not be listed (or only partly, in
	// which case VMs holds those that were).
	Error string     `json:"error"`
	VMs   []cloud.VM `json:"vms"`
}

// CloudStore keeps the VMs found by the last discovery of each cloud
// account as JSON at Path (<DataDir>/cloud-hosts.json), so cloud hosts stay
// in the inventory (and interrupted rotations can resume) without asking
// the provider again. A missing file holds no VMs.
type CloudStore struct{ Path string }

type cloudFile struct {
	Version  int              `json:"version"`
	Accounts []CloudDiscovery `json:"accounts"`
}

const cloudFileVersion = 1

var cloudMu sync.Mutex

// List returns the stored discoveries.
func (s *CloudStore) List() ([]CloudDiscovery, error) {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	return s.load()
}

func (s *CloudStore) load() ([]CloudDiscovery, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read cloud hosts: %w", err)
	}
	var f cloudFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("read cloud hosts %s: %w", s.Path, err)
	}
	return f.Accounts, nil
}

func (s *CloudStore) save(list []CloudDiscovery) error {
	if list == nil {
		list = []CloudDiscovery{}
	}
	data, err := json.MarshalIndent(cloudFile{Version: cloudFileVersion, Accounts: list}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(s.Path, append(data, '\n')); err != nil {
		return fmt.Errorf("write cloud hosts: %w", err)
	}
	return nil
}

// Put stores d in place of the account's previous discovery. When d has
// an error and no VMs, the VMs of the previous discovery are kept, so a
// provider outage does not drop the hosts.
func (s *CloudStore) Put(d CloudDiscovery) error {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(x CloudDiscovery) bool { return x.AccountID == d.AccountID })
	if i >= 0 {
		if d.Error != "" && len(d.VMs) == 0 {
			d.VMs = list[i].VMs
		}
		list[i] = d
	} else {
		list = append(list, d)
	}
	return s.save(list)
}

// Delete forgets the VMs of an account. A missing account is not an error.
func (s *CloudStore) Delete(accountID string) error {
	cloudMu.Lock()
	defer cloudMu.Unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	n := len(list)
	list = slices.DeleteFunc(list, func(x CloudDiscovery) bool { return x.AccountID == accountID })
	if len(list) == n {
		return nil
	}
	return s.save(list)
}

// CloudIDPrefix starts the inventory ID of a cloud host:
// "cloud:<account ID>:<VM ID>".
const CloudIDPrefix = "cloud:"

// CloudHosts builds the inventory hosts of the discovered VMs of the
// cloud accounts in accs (discoveries of other accounts are ignored). Each
// host is aliased "<provider>:<account>:<name>", logs in as the account's
// SSH user on port 22 at the VM's public IPv4 (or IPv6) address, and uses
// the default identities, like an ssh_config host without settings.
func CloudHosts(ds []CloudDiscovery, accs []accounts.Account) []Host {
	var out []Host
	used := map[string]bool{}
	for _, a := range accs {
		if !a.Provider.IsCloud() {
			continue
		}
		i := slices.IndexFunc(ds, func(d CloudDiscovery) bool { return d.AccountID == a.ID })
		if i < 0 {
			continue
		}
		prefix := string(a.Provider) + ":" + slug(a.Name, a.ID) + ":"
		for _, vm := range ds[i].VMs {
			addr := vm.Address()
			if addr == "" || vm.ID == "" {
				continue
			}
			alias := prefix + slug(vm.Name, vm.ID)
			if used[alias] {
				alias += "-" + slug(vm.ID, vm.ID)
			}
			used[alias] = true
			hc := (&sshconfig.Config{}).Resolve(alias)
			hc.HostName = addr
			hc.User = a.SSHUser()
			hc.Port = 22
			hc.ProxyJump = nil
			out = append(out, Host{
				ID:     CloudIDPrefix + a.ID + ":" + vm.ID,
				Alias:  alias,
				Source: SourceCloud,
				Config: hc,
				Cloud: &CloudRef{
					AccountID: a.ID, Provider: a.Provider, AccountName: a.Label(),
					VMID: vm.ID, VMName: vm.Name, Region: vm.Region,
				},
			})
		}
	}
	return out
}

// MergeCloud appends the cloud hosts to hosts (the config and manual
// hosts). A VM whose address is the HostName of a config or manual host is
// not added: that host wins and is tagged with the VM's account in AlsoIn.
func MergeCloud(hosts, cloudHosts []Host) []Host {
	for _, c := range cloudHosts {
		addr := strings.ToLower(c.Config.HostName)
		matched := false
		for i := range hosts {
			h := &hosts[i]
			if h.Source == SourceCloud || !strings.EqualFold(strings.Trim(h.Config.HostName, "[]"), addr) {
				continue
			}
			matched = true
			if !slices.ContainsFunc(h.AlsoIn, func(r CloudRef) bool { return r.AccountID == c.Cloud.AccountID && r.VMID == c.Cloud.VMID }) {
				h.AlsoIn = append(h.AlsoIn, *c.Cloud)
			}
		}
		if !matched {
			hosts = append(hosts, c)
		}
	}
	return hosts
}

// slug makes s safe for an alias: lower case letters, digits, '.', '_' and
// '-', with runs of anything else turned into one '-'. An empty result
// falls back to fallback (slugged the same way, without falling back).
func slug(s, fallback string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if r := []rune(out); len(r) > 63 {
		out = strings.Trim(string(r[:63]), "-")
	}
	if out == "" && fallback != s {
		return slug(fallback, fallback)
	}
	if out == "" {
		return "vm"
	}
	return out
}
