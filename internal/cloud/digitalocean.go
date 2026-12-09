package cloud

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/idsulik/rossh/internal/accounts"
)

const digitalOceanAPI = "https://api.digitalocean.com/v2"

// digitalOcean is the DigitalOcean API of one account, authenticated with
// a personal access token.
type digitalOcean struct {
	c *jsonClient
}

func newDigitalOcean(api, token string, hc *http.Client) (*digitalOcean, error) {
	c, err := newJSONClient(accounts.DigitalOcean, api, token, hc)
	if err != nil {
		return nil, err
	}
	return &digitalOcean{c: c}, nil
}

const doPerPage = 200

type doMeta struct {
	Meta struct {
		Total int `json:"total"`
	} `json:"meta"`
}

type doKey struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
}

func (k doKey) key() Key {
	line, fp := parsePublicKey(k.PublicKey)
	return Key{ID: strconv.FormatInt(k.ID, 10), Name: k.Name, PublicKey: line, Fingerprint: fp}
}

func (d *digitalOcean) Check(ctx context.Context) (string, error) {
	var out doMeta
	if err := d.c.do(ctx, http.MethodGet, "/account/keys", url.Values{"per_page": {"1"}}, nil, &out); err != nil {
		return "", err
	}
	n := out.Meta.Total
	return fmt.Sprintf("%d SSH key%s in the account", n, plural(n)), nil
}

func (d *digitalOcean) ListVMs(ctx context.Context) ([]VM, error) {
	var vms []VM
	seen := 0
	for page := 1; page <= maxPages; page++ {
		var out struct {
			doMeta
			Droplets []struct {
				ID       int64  `json:"id"`
				Name     string `json:"name"`
				Status   string `json:"status"`
				Networks struct {
					V4 []doNetwork `json:"v4"`
					V6 []doNetwork `json:"v6"`
				} `json:"networks"`
				Region struct {
					Slug string `json:"slug"`
				} `json:"region"`
			} `json:"droplets"`
		}
		q := url.Values{"per_page": {strconv.Itoa(doPerPage)}, "page": {strconv.Itoa(page)}}
		if err := d.c.do(ctx, http.MethodGet, "/droplets", q, nil, &out); err != nil {
			return nil, err
		}
		for _, dr := range out.Droplets {
			if dr.Status != "active" {
				continue
			}
			vm := VM{ID: strconv.FormatInt(dr.ID, 10), Name: dr.Name, Region: dr.Region.Slug, IPv4: publicIP(dr.Networks.V4), IPv6: publicIP(dr.Networks.V6)}
			if vm.Address() != "" {
				vms = append(vms, vm)
			}
		}
		seen += len(out.Droplets)
		if len(out.Droplets) == 0 || seen >= out.Meta.Total {
			break
		}
	}
	return vms, nil
}

type doNetwork struct {
	IPAddress string `json:"ip_address"`
	Type      string `json:"type"`
}

func publicIP(ns []doNetwork) string {
	for _, n := range ns {
		if n.Type == "public" && n.IPAddress != "" {
			return n.IPAddress
		}
	}
	return ""
}

func (d *digitalOcean) ListKeys(ctx context.Context) ([]Key, error) {
	var keys []Key
	seen := 0
	for page := 1; page <= maxPages; page++ {
		var out struct {
			doMeta
			SSHKeys []doKey `json:"ssh_keys"`
		}
		q := url.Values{"per_page": {strconv.Itoa(doPerPage)}, "page": {strconv.Itoa(page)}}
		if err := d.c.do(ctx, http.MethodGet, "/account/keys", q, nil, &out); err != nil {
			return nil, err
		}
		for _, k := range out.SSHKeys {
			keys = append(keys, k.key())
		}
		seen += len(out.SSHKeys)
		if len(out.SSHKeys) == 0 || seen >= out.Meta.Total {
			break
		}
	}
	return keys, nil
}

func (d *digitalOcean) ImportKey(ctx context.Context, _, name, publicKey string) (Key, error) {
	var out struct {
		SSHKey doKey `json:"ssh_key"`
	}
	body := map[string]string{"name": name, "public_key": publicKey}
	if err := d.c.do(ctx, http.MethodPost, "/account/keys", nil, body, &out); err != nil {
		return Key{}, err
	}
	return out.SSHKey.key(), nil
}

func (d *digitalOcean) DeleteKey(ctx context.Context, k Key) error {
	if _, err := strconv.ParseInt(k.ID, 10, 64); err != nil {
		return fmt.Errorf("invalid DigitalOcean key ID %q", k.ID)
	}
	return d.c.do(ctx, http.MethodDelete, "/account/keys/"+k.ID, nil, nil, nil)
}
