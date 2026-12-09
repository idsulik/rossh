// Package inventory lists the hosts rossh can work on: the concrete hosts of
// the user's ssh_config, then the hosts added manually in rossh, then the
// VMs discovered in the user's cloud accounts, with hosts that reach the
// same login endpoint marked as duplicates.
package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// Source tells where a host comes from.
type Source string

const (
	// SourceConfig marks hosts named on a Host line of ssh_config.
	SourceConfig Source = "config"
	// SourceManual marks hosts added manually in rossh.
	SourceManual Source = "manual"
	// SourceCloud marks VMs discovered in a cloud account.
	SourceCloud Source = "cloud"
)

// Host is one entry of the inventory.
type Host struct {
	ID     string               `json:"id"`
	Alias  string               `json:"alias"`
	Source Source               `json:"source"`
	Config sshconfig.HostConfig `json:"config"`
	// Endpoint identifies the login target: lower(hostname):port:user.
	Endpoint string `json:"endpoint"`
	// DuplicateOf is the ID of the first host with the same Endpoint, or
	// "" if this host is the first.
	DuplicateOf string `json:"duplicateOf"`
	// Cloud names the account and VM of a cloud host; nil for others.
	Cloud *CloudRef `json:"cloud,omitempty"`
	// AlsoIn lists the cloud VMs that are this (config or manual) host:
	// their address is its HostName, so they are not listed again.
	AlsoIn []CloudRef `json:"alsoIn,omitempty"`
}

// Inventory combines the parsed ssh_config with the manual host store and
// the discovered cloud VMs. Any of them may be nil. Inventory implements
// sshclient.Resolver.
type Inventory struct {
	Config *sshconfig.Config
	Manual *ManualStore
	// Cloud holds the VMs of the last discovery; Accounts the accounts
	// they belong to. Both are needed for cloud hosts.
	Cloud    *CloudStore
	Accounts *accounts.Store
}

// Hosts returns the config hosts in file order, then the manual hosts in the
// order they were added, then the cloud hosts (see CloudHosts and
// MergeCloud). Each host whose endpoint was already seen gets DuplicateOf
// set to the ID of the first host with that endpoint.
func (inv *Inventory) Hosts() ([]Host, error) {
	var hosts []Host

	cfg := inv.config()
	for _, alias := range cfg.Hosts() {
		hosts = append(hosts, Host{
			ID:     configID(alias),
			Alias:  alias,
			Source: SourceConfig,
			Config: cfg.Resolve(alias),
		})
	}

	manual, err := inv.manualHosts()
	if err != nil {
		return nil, err
	}
	for _, m := range manual {
		hc := manualConfig(m)
		hosts = append(hosts, Host{
			ID:     manualID(m.ID),
			Alias:  hc.Alias,
			Source: SourceManual,
			Config: hc,
		})
	}

	cloudHosts, err := inv.cloudHosts()
	if err != nil {
		return nil, err
	}
	hosts = MergeCloud(hosts, cloudHosts)
	MarkDuplicates(hosts)
	return hosts, nil
}

// MarkDuplicates sets each host's Endpoint and, for a host whose endpoint
// was already seen, DuplicateOf.
func MarkDuplicates(hosts []Host) {
	first := map[string]string{}
	for i := range hosts {
		h := &hosts[i]
		h.Endpoint = Endpoint(h.Config)
		h.DuplicateOf = ""
		if id, ok := first[h.Endpoint]; ok {
			h.DuplicateOf = id
		} else {
			first[h.Endpoint] = h.ID
		}
	}
}

// cloudHosts returns the hosts of the discovered VMs. A cloud store that
// cannot be read is reported; without a store or accounts there are none.
func (inv *Inventory) cloudHosts() ([]Host, error) {
	if inv.Cloud == nil || inv.Accounts == nil {
		return nil, nil
	}
	ds, err := inv.Cloud.List()
	if err != nil {
		return nil, err
	}
	if len(ds) == 0 {
		return nil, nil
	}
	accs, err := inv.Accounts.List()
	if err != nil {
		return nil, fmt.Errorf("list cloud accounts: %w", err)
	}
	return CloudHosts(ds, accs), nil
}

// Resolve returns the effective configuration of alias. A concrete
// ssh_config host wins over a manual host with the same alias; an alias that
// is neither is resolved through ssh_config, so patterns such as "Host *"
// apply as they would in OpenSSH.
func (inv *Inventory) Resolve(alias string) sshconfig.HostConfig {
	cfg := inv.config()
	for _, a := range cfg.Hosts() {
		if a == alias {
			return cfg.Resolve(alias)
		}
	}
	if manual, err := inv.manualHosts(); err == nil {
		for _, m := range manual {
			if m.Alias == alias {
				return manualConfig(m)
			}
		}
	}
	if strings.Count(alias, ":") >= 2 {
		if cloudHosts, err := inv.cloudHosts(); err == nil {
			for _, h := range cloudHosts {
				if h.Alias == alias {
					return h.Config
				}
			}
		}
	}
	return cfg.Resolve(alias)
}

// Endpoint returns the dedupe key of a host: lower(HostName):Port:User.
func Endpoint(hc sshconfig.HostConfig) string {
	return strings.ToLower(hc.HostName) + ":" + strconv.Itoa(hc.Port) + ":" + hc.User
}

func (inv *Inventory) config() *sshconfig.Config {
	if inv.Config == nil {
		return &sshconfig.Config{}
	}
	return inv.Config
}

func (inv *Inventory) manualHosts() ([]ManualHost, error) {
	if inv.Manual == nil {
		return nil, nil
	}
	hosts, err := inv.Manual.List()
	if err != nil {
		return nil, fmt.Errorf("list manual hosts: %w", err)
	}
	return hosts, nil
}

func configID(alias string) string { return "config:" + alias }
func manualID(id string) string    { return "manual:" + id }

// manualConfig builds the configuration of a manual host. Unset fields take
// the same defaults as an ssh_config host without settings: port 22, the
// local user name and the default identity files. ssh_config itself is not
// applied, so a manual host behaves exactly as entered.
func manualConfig(m ManualHost) sshconfig.HostConfig {
	alias := m.Alias
	if alias == "" {
		alias = m.HostName
	}
	// Resolving against an empty configuration yields the defaults.
	hc := (&sshconfig.Config{}).Resolve(alias)
	hc.HostName = m.HostName
	if m.User != "" {
		hc.User = m.User
	}
	if m.Port > 0 {
		hc.Port = m.Port
	}
	if m.IdentityFile != "" {
		hc.IdentityFiles = []string{expandHome(m.IdentityFile)}
	}
	hc.ProxyJump = nil
	for _, hop := range strings.Split(m.ProxyJump, ",") {
		if hop = strings.TrimSpace(hop); hop != "" && !strings.EqualFold(hop, "none") {
			hc.ProxyJump = append(hc.ProxyJump, hop)
		}
	}
	return hc
}

// expandHome expands a leading "~" to the user's home directory.
func expandHome(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	if p == "~" {
		return home
	}
	return filepath.Join(home, p[2:])
}
