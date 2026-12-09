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

// gitLab is the GitLab REST API v4 (gitlab.com or self-managed). It needs a
// fine-grained personal access token with the user permissions SSH Key
// (create, read, delete) and User (read), or a legacy token with the api scope, since no narrower
// legacy scope covers a user's SSH keys.
type gitLab struct {
	c  *client
	ep Endpoint
}

func newGitLab(apiBase, token string, ep Endpoint, hc *http.Client) (*gitLab, error) {
	c, err := newClient(accounts.GitLab, apiBase, token, func(r *http.Request) {
		r.Header.Set("PRIVATE-TOKEN", token)
	}, hc)
	if err != nil {
		return nil, err
	}
	return &gitLab{c: c, ep: ep}, nil
}

func (g *gitLab) SSHEndpoint() Endpoint { return g.ep }

func (g *gitLab) Identity(ctx context.Context) (string, error) {
	var u struct {
		Username string `json:"username"`
	}
	if _, err := g.c.do(ctx, http.MethodGet, g.c.endpoint("/user", nil), nil, &u); err != nil {
		return "", err
	}
	return u.Username, nil
}

type gitlabKey struct {
	ID        int64     `json:"id"`
	Title     string    `json:"title"`
	Key       string    `json:"key"`
	CreatedAt time.Time `json:"created_at"`
	// UsageType is "auth", "signing" or "auth_and_signing"; GitLab before
	// 15.7 does not send it (every key is an authentication key).
	UsageType  string     `json:"usage_type"`
	LastUsedAt *time.Time `json:"last_used_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

const (
	gitlabSigning        = "signing"
	gitlabAuthAndSigning = "auth_and_signing"
)

func (k gitlabKey) toKey() Key {
	pub, fp := parsePublicKey(k.Key)
	usage := k.UsageType
	if usage == "" {
		usage = "auth" // GitLab before 15.7: every key authenticates
	}
	return WithType(Key{
		ID:          strconv.FormatInt(k.ID, 10),
		Title:       k.Title,
		PublicKey:   pub,
		Fingerprint: fp,
		CreatedAt:   k.CreatedAt,
		AlsoSigning: k.UsageType == gitlabAuthAndSigning,
		UsageType:   usage,
		LastUsedAt:  k.LastUsedAt,
		ExpiresAt:   k.ExpiresAt,
	})
}

// ListKeys lists the user's keys and leaves out signing-only keys.
func (g *gitLab) ListKeys(ctx context.Context) ([]Key, error) {
	q := url.Values{"per_page": {"100"}}
	next := g.c.endpoint("/user/keys", q)
	var out []Key
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, errors.New("GitLab returned too many pages of SSH keys")
		}
		var keys []gitlabKey
		h, err := g.c.do(ctx, http.MethodGet, next, nil, &keys)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			if k.UsageType == gitlabSigning {
				continue
			}
			out = append(out, k.toKey())
		}
		next = nextLink(h)
		if next == "" {
			if p := h.Get("X-Next-Page"); p != "" {
				if _, err := strconv.Atoi(p); err == nil {
					q.Set("page", p)
					next = g.c.endpoint("/user/keys", q)
				}
			}
		}
	}
	return out, nil
}

// AddKey adds an authentication-only key.
func (g *gitLab) AddKey(ctx context.Context, title, publicKey string) (Key, error) {
	var k gitlabKey
	body := map[string]string{"title": title, "key": publicKey, "usage_type": "auth"}
	if _, err := g.c.do(ctx, http.MethodPost, g.c.endpoint("/user/keys", nil), body, &k); err != nil {
		return Key{}, err
	}
	return k.toKey(), nil
}

func (g *gitLab) DeleteKey(ctx context.Context, id string) error {
	if _, err := strconv.ParseInt(id, 10, 64); err != nil {
		return errors.New("invalid GitLab key ID " + strconv.Quote(id))
	}
	_, err := g.c.do(ctx, http.MethodDelete, g.c.endpoint("/user/keys/"+id, nil), nil, nil)
	return err
}
