package gitprov

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
)

// bitbucket is the Bitbucket Cloud REST API 2.0. It uses an Atlassian API
// token with HTTP basic authentication (the account email as user name);
// the token needs read and write access to the account's SSH keys, and read
// access to the account, to learn its user ID.
type bitbucket struct {
	c  *client
	ep Endpoint

	mu   sync.Mutex
	uuid string // the account's UUID, "{…}", once known
}

func newBitbucket(apiBase, username, token string, ep Endpoint, hc *http.Client) (*bitbucket, error) {
	if username == "" {
		return nil, errors.New("a Bitbucket account needs the email address its API token is used with")
	}
	c, err := newClient(accounts.Bitbucket, apiBase, token, func(r *http.Request) {
		r.SetBasicAuth(username, token)
	}, hc)
	if err != nil {
		return nil, err
	}
	return &bitbucket{c: c, ep: ep}, nil
}

func (b *bitbucket) SSHEndpoint() Endpoint { return b.ep }

type bitbucketUser struct {
	UUID        string `json:"uuid"`
	Nickname    string `json:"nickname"`
	DisplayName string `json:"display_name"`
}

var bitbucketUUID = regexp.MustCompile(`^\{[0-9a-fA-F-]{1,64}\}$`)

func (b *bitbucket) user(ctx context.Context) (bitbucketUser, error) {
	var u bitbucketUser
	if _, err := b.c.do(ctx, http.MethodGet, b.c.endpoint("/user", nil), nil, &u); err != nil {
		return u, err
	}
	if !bitbucketUUID.MatchString(u.UUID) {
		return u, errors.New("Bitbucket did not return the account's user ID")
	}
	b.mu.Lock()
	b.uuid = u.UUID
	b.mu.Unlock()
	return u, nil
}

// userUUID returns the account's UUID, asking Bitbucket once.
func (b *bitbucket) userUUID(ctx context.Context) (string, error) {
	b.mu.Lock()
	id := b.uuid
	b.mu.Unlock()
	if id != "" {
		return id, nil
	}
	u, err := b.user(ctx)
	return u.UUID, err
}

func (b *bitbucket) Identity(ctx context.Context) (string, error) {
	u, err := b.user(ctx)
	if err != nil {
		return "", err
	}
	if u.Nickname != "" {
		return u.Nickname, nil
	}
	return u.DisplayName, nil
}

type bitbucketKey struct {
	UUID      string    `json:"uuid"`
	Key       string    `json:"key"`
	Label     string    `json:"label"`
	CreatedOn time.Time `json:"created_on"`
}

func (k bitbucketKey) toKey() Key {
	pub, fp := parsePublicKey(k.Key)
	return WithType(Key{ID: k.UUID, Title: k.Label, PublicKey: pub, Fingerprint: fp, CreatedAt: k.CreatedOn})
}

func (b *bitbucket) keysPath(ctx context.Context) (string, error) {
	id, err := b.userUUID(ctx)
	if err != nil {
		return "", err
	}
	return "/users/" + id + "/ssh-keys", nil
}

func (b *bitbucket) ListKeys(ctx context.Context) ([]Key, error) {
	p, err := b.keysPath(ctx)
	if err != nil {
		return nil, err
	}
	next := b.c.endpoint(p, url.Values{"pagelen": {"100"}})
	var out []Key
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, errors.New("Bitbucket returned too many pages of SSH keys")
		}
		var resp struct {
			Values []bitbucketKey `json:"values"`
			Next   string         `json:"next"`
		}
		if _, err := b.c.do(ctx, http.MethodGet, next, nil, &resp); err != nil {
			return nil, err
		}
		for _, k := range resp.Values {
			out = append(out, k.toKey())
		}
		next = resp.Next
	}
	return out, nil
}

func (b *bitbucket) AddKey(ctx context.Context, title, publicKey string) (Key, error) {
	p, err := b.keysPath(ctx)
	if err != nil {
		return Key{}, err
	}
	var k bitbucketKey
	body := map[string]string{"key": publicKey, "label": title}
	if _, err := b.c.do(ctx, http.MethodPost, b.c.endpoint(p, nil), body, &k); err != nil {
		return Key{}, err
	}
	return k.toKey(), nil
}

func (b *bitbucket) DeleteKey(ctx context.Context, id string) error {
	if !bitbucketUUID.MatchString(id) {
		return errors.New("invalid Bitbucket key ID " + strconv.Quote(id))
	}
	p, err := b.keysPath(ctx)
	if err != nil {
		return err
	}
	_, err = b.c.do(ctx, http.MethodDelete, b.c.endpoint(p+"/"+id, nil), nil, nil)
	return err
}
