package cloud

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
)

const hetznerAPI = "https://api.hetzner.cloud/v1"

// hetzner is the Hetzner Cloud API of one project, authenticated with a
// project API token.
type hetzner struct {
	c *jsonClient
}

func newHetzner(api, token string, hc *http.Client) (*hetzner, error) {
	c, err := newJSONClient(accounts.Hetzner, api, token, hc)
	if err != nil {
		return nil, err
	}
	return &hetzner{c: c}, nil
}

type hetznerPagination struct {
	Meta struct {
		Pagination struct {
			NextPage     *int `json:"next_page"`
			TotalEntries int  `json:"total_entries"`
		} `json:"pagination"`
	} `json:"meta"`
}

type hetznerKey struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"`
	Created   time.Time `json:"created"`
}

func (k hetznerKey) key() Key {
	line, fp := parsePublicKey(k.PublicKey)
	return Key{ID: strconv.FormatInt(k.ID, 10), Name: k.Name, PublicKey: line, Fingerprint: fp, CreatedAt: k.Created}
}

func (h *hetzner) Check(ctx context.Context) (string, error) {
	var out hetznerPagination
	if err := h.c.do(ctx, http.MethodGet, "/ssh_keys", url.Values{"per_page": {"1"}}, nil, &out); err != nil {
		return "", err
	}
	n := out.Meta.Pagination.TotalEntries
	return fmt.Sprintf("%d SSH key%s in the project", n, plural(n)), nil
}

func (h *hetzner) ListVMs(ctx context.Context) ([]VM, error) {
	var vms []VM
	for page := 1; page <= maxPages; page++ {
		var out struct {
			hetznerPagination
			Servers []struct {
				ID        int64  `json:"id"`
				Name      string `json:"name"`
				Status    string `json:"status"`
				PublicNet struct {
					IPv4 *struct {
						IP string `json:"ip"`
					} `json:"ipv4"`
					IPv6 *struct {
						IP string `json:"ip"`
					} `json:"ipv6"`
				} `json:"public_net"`
				Datacenter struct {
					Location struct {
						Name string `json:"name"`
					} `json:"location"`
				} `json:"datacenter"`
			} `json:"servers"`
		}
		q := url.Values{"status": {"running"}, "per_page": {"50"}, "page": {strconv.Itoa(page)}}
		if err := h.c.do(ctx, http.MethodGet, "/servers", q, nil, &out); err != nil {
			return nil, err
		}
		for _, s := range out.Servers {
			if s.Status != "running" {
				continue
			}
			vm := VM{ID: strconv.FormatInt(s.ID, 10), Name: s.Name, Region: s.Datacenter.Location.Name}
			if s.PublicNet.IPv4 != nil {
				vm.IPv4 = s.PublicNet.IPv4.IP
			}
			if s.PublicNet.IPv6 != nil {
				vm.IPv6 = hetznerIPv6Host(s.PublicNet.IPv6.IP)
			}
			if vm.Address() != "" {
				vms = append(vms, vm)
			}
		}
		if out.Meta.Pagination.NextPage == nil {
			break
		}
	}
	return vms, nil
}

// hetznerIPv6Host returns the address a Hetzner server answers on in its
// IPv6 network: Hetzner assigns a /64 and configures its first address
// (::1) on the server.
func hetznerIPv6Host(network string) string {
	p, err := netip.ParsePrefix(network)
	if err != nil {
		if a, err := netip.ParseAddr(network); err == nil {
			return a.String()
		}
		return ""
	}
	return p.Masked().Addr().Next().String()
}

func (h *hetzner) ListKeys(ctx context.Context) ([]Key, error) {
	var keys []Key
	for page := 1; page <= maxPages; page++ {
		var out struct {
			hetznerPagination
			SSHKeys []hetznerKey `json:"ssh_keys"`
		}
		q := url.Values{"per_page": {"50"}, "page": {strconv.Itoa(page)}}
		if err := h.c.do(ctx, http.MethodGet, "/ssh_keys", q, nil, &out); err != nil {
			return nil, err
		}
		for _, k := range out.SSHKeys {
			keys = append(keys, k.key())
		}
		if out.Meta.Pagination.NextPage == nil {
			break
		}
	}
	return keys, nil
}

func (h *hetzner) ImportKey(ctx context.Context, _, name, publicKey string) (Key, error) {
	var out struct {
		SSHKey hetznerKey `json:"ssh_key"`
	}
	body := map[string]string{"name": name, "public_key": publicKey}
	if err := h.c.do(ctx, http.MethodPost, "/ssh_keys", nil, body, &out); err != nil {
		return Key{}, err
	}
	return out.SSHKey.key(), nil
}

func (h *hetzner) DeleteKey(ctx context.Context, k Key) error {
	if _, err := strconv.ParseInt(k.ID, 10, 64); err != nil {
		return fmt.Errorf("invalid Hetzner key ID %q", k.ID)
	}
	return h.c.do(ctx, http.MethodDelete, "/ssh_keys/"+k.ID, nil, nil, nil)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
