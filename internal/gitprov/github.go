package gitprov

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
)

// gitHub is the GitHub REST API (github.com or GitHub Enterprise Server).
// It needs a fine-grained token with "Git SSH keys: read & write" or a
// classic token with admin:public_key.
type gitHub struct {
	c  *client
	ep Endpoint
}

func newGitHub(apiBase, token string, ep Endpoint, hc *http.Client) (*gitHub, error) {
	c, err := newClient(accounts.GitHub, apiBase, token, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Accept", "application/vnd.github+json")
		r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}, hc)
	if err != nil {
		return nil, err
	}
	return &gitHub{c: c, ep: ep}, nil
}

func (g *gitHub) SSHEndpoint() Endpoint { return g.ep }

func (g *gitHub) Identity(ctx context.Context) (string, error) {
	var u struct {
		Login string `json:"login"`
	}
	if _, err := g.c.do(ctx, http.MethodGet, g.c.endpoint("/user", nil), nil, &u); err != nil {
		return "", err
	}
	return u.Login, nil
}

type githubKey struct {
	ID        int64     `json:"id"`
	Key       string    `json:"key"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"created_at"`
}

func (k githubKey) toKey() Key {
	pub, fp := parsePublicKey(k.Key)
	return WithType(Key{ID: strconv.FormatInt(k.ID, 10), Title: k.Title, PublicKey: pub, Fingerprint: fp, CreatedAt: k.CreatedAt})
}

// ListKeys lists /user/keys, which holds authentication keys only (signing
// keys are under /user/ssh_signing_keys and never touched).
func (g *gitHub) ListKeys(ctx context.Context) ([]Key, error) {
	next := g.c.endpoint("/user/keys", url.Values{"per_page": {"100"}})
	var out []Key
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, errors.New("GitHub returned too many pages of SSH keys")
		}
		var keys []githubKey
		h, err := g.c.do(ctx, http.MethodGet, next, nil, &keys)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			out = append(out, k.toKey())
		}
		next = nextLink(h)
	}
	return out, nil
}

func (g *gitHub) AddKey(ctx context.Context, title, publicKey string) (Key, error) {
	var k githubKey
	body := map[string]string{"title": title, "key": publicKey}
	if _, err := g.c.do(ctx, http.MethodPost, g.c.endpoint("/user/keys", nil), body, &k); err != nil {
		return Key{}, err
	}
	return k.toKey(), nil
}

func (g *gitHub) DeleteKey(ctx context.Context, id string) error {
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		return errors.New("invalid GitHub key ID " + strconv.Quote(id))
	}
	_, err := g.c.do(ctx, http.MethodDelete, g.c.endpoint("/user/keys/"+id, nil), nil, nil)
	return err
}
