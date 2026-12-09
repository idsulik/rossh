// Package gitprov talks to Git hosting providers (GitHub and GitHub
// Enterprise Server, GitLab and self-managed GitLab, Bitbucket Cloud) to
// list, add and delete the SSH authentication keys of the token owner's
// account, and replaces an old key with a new one in a verify-before-delete
// order (see Replace).
//
// Tokens go only to the provider they belong to: requests are refused for
// any address outside the account's API origin, redirects are never
// followed, and plain HTTP is refused except to loopback addresses (tests).
// A token never appears in an error message.
package gitprov

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/secrets"
)

// Key is an SSH authentication key on a provider account.
type Key struct {
	// ID is the provider's key ID, used to delete the key.
	ID    string `json:"id"`
	Title string `json:"title"`
	// PublicKey is the key in authorized_keys form, "<type> <base64>".
	PublicKey string `json:"publicKey"`
	// Fingerprint is the SHA256 fingerprint, or "" if the key could not be
	// parsed.
	Fingerprint string `json:"fingerprint"`
	// Type is the key family ("ed25519", "rsa", "ecdsa" or
	// "unsupported") and Bits its size, when the key parses.
	Type      string    `json:"type,omitempty"`
	Bits      int       `json:"bits,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	// AlsoSigning is set for a GitLab key that is used for both
	// authentication and commit signing.
	AlsoSigning bool `json:"alsoSigning"`
	// UsageType is GitLab's usage type of the key: "auth" or
	// "auth_and_signing" ("signing" keys are never listed). It is "" for
	// other providers, whose listed keys are all authentication keys.
	UsageType string `json:"usageType,omitempty"`
	// LastUsedAt and ExpiresAt are set when the provider reports them
	// (GitLab).
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
}

// Signing reports whether the key is also used for commit signing, so that
// rossh must not delete it.
func (k Key) Signing() bool {
	return k.AlsoSigning || k.UsageType == gitlabSigning || k.UsageType == gitlabAuthAndSigning
}

// Endpoint is a provider's SSH endpoint.
type Endpoint struct {
	Host string `json:"host"`
	// Port is 0 when the account does not set one: ssh_config, then 22,
	// applies.
	Port int    `json:"port"`
	User string `json:"user"`
}

// String formats the endpoint as user@host[:port].
func (e Endpoint) String() string {
	s := e.User + "@" + e.Host
	if e.Port != 0 && e.Port != 22 {
		s += ":" + strconv.Itoa(e.Port)
	}
	return s
}

// Provider is the API of one provider account, authenticated with its
// token. Only authentication keys are listed and changed; signing keys are
// never touched.
type Provider interface {
	// Identity checks the token and returns the account's user name.
	Identity(ctx context.Context) (string, error)
	// ListKeys returns the account's SSH authentication keys.
	ListKeys(ctx context.Context) ([]Key, error)
	// AddKey adds publicKey (authorized_keys form) with the given title.
	AddKey(ctx context.Context, title, publicKey string) (Key, error)
	// DeleteKey deletes the key with the given provider ID.
	DeleteKey(ctx context.Context, id string) error
	// SSHEndpoint is where Git over SSH reaches the provider.
	SSHEndpoint() Endpoint
}

// DefaultTimeout bounds each HTTP request when New is given no client.
const DefaultTimeout = 30 * time.Second

// New returns the Provider for account a, authenticated with token. client
// may be nil for a default client; its CheckRedirect is replaced so that
// redirects are never followed.
func New(a accounts.Account, token string, client *http.Client) (Provider, error) {
	a, err := accounts.Normalize(a)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("no token")
	}
	ep, err := sshEndpoint(a)
	if err != nil {
		return nil, err
	}
	switch a.Provider {
	case accounts.GitHub:
		return newGitHub(githubAPI(a.BaseURL), token, ep, client)
	case accounts.GitLab:
		return newGitLab(gitlabAPI(a.BaseURL), token, ep, client)
	case accounts.Bitbucket:
		return newBitbucket(bitbucketAPI, a.Username, token, ep, client)
	}
	return nil, fmt.Errorf("unsupported provider %q", a.Provider)
}

// SSHEndpointOf returns the SSH endpoint of account a without needing a
// token.
func SSHEndpointOf(a accounts.Account) (Endpoint, error) {
	return sshEndpoint(a)
}

func sshEndpoint(a accounts.Account) (Endpoint, error) {
	ep := Endpoint{User: "git"}
	if a.SSHHost != "" {
		h, p, err := accounts.SplitHostPort(a.SSHHost)
		if err != nil {
			return ep, err
		}
		ep.Host, ep.Port = h, p
		return ep, nil
	}
	switch a.Provider {
	case accounts.Bitbucket:
		ep.Host = "bitbucket.org"
		return ep, nil
	case accounts.GitHub:
		ep.Host = "github.com"
	case accounts.GitLab:
		ep.Host = "gitlab.com"
	}
	if a.BaseURL != "" {
		u, err := url.Parse(a.BaseURL)
		if err != nil {
			return ep, err
		}
		ep.Host = strings.ToLower(u.Hostname())
	}
	return ep, nil
}

// githubAPI returns the REST API root for a GitHub base URL.
func githubAPI(base string) string {
	if base == "" {
		return "https://api.github.com"
	}
	u, err := url.Parse(base)
	if err == nil && strings.HasSuffix(u.Hostname(), ".ghe.com") && u.Path == "" {
		// GitHub Enterprise Cloud with data residency.
		return "https://api." + u.Host
	}
	if strings.HasSuffix(base, "/api/v3") {
		return base
	}
	return base + "/api/v3"
}

// gitlabAPI returns the REST API root for a GitLab base URL.
func gitlabAPI(base string) string {
	if base == "" {
		base = "https://gitlab.com"
	}
	if strings.HasSuffix(base, "/api/v4") {
		return base
	}
	return base + "/api/v4"
}

const bitbucketAPI = "https://api.bitbucket.org/2.0"

// maxBody bounds how much of a response is read.
const maxBody = 4 << 20

// maxPages bounds pagination, against a provider that never ends a list.
const maxPages = 50

// errRedirect stops a redirect; the token must not follow it.
var errRedirect = errors.New("the provider answered with a redirect, which rossh does not follow")

// APIError is an error response from a provider.
type APIError struct {
	Provider accounts.Provider
	Status   int
	// Message is the provider's explanation, with any token removed.
	Message string
	// RateLimited is set when the provider refused because of its rate
	// limit; RetryAfter is how long it asked to wait, if it said.
	RateLimited bool
	RetryAfter  time.Duration
}

func (e *APIError) Error() string {
	label := e.Provider.Label()
	if e.RateLimited {
		if e.RetryAfter > 0 {
			return fmt.Sprintf("%s rate limit reached; try again in %s", label, e.RetryAfter.Round(time.Second))
		}
		return label + " rate limit reached; try again later"
	}
	var hint string
	switch e.Status {
	case http.StatusUnauthorized:
		hint = "the token was rejected; it may be wrong, expired or revoked"
	case http.StatusForbidden, http.StatusNotFound:
		hint = "the token may lack the permission to manage SSH keys"
		if e.Provider == accounts.GitLab && strings.Contains(e.Message, "insufficient_granular_scope") {
			hint = "a fine-grained token needs, under User permissions, SSH Key: Create, Read and Delete, and User: Read"
		}
	}
	msg := fmt.Sprintf("%s answered %d %s", label, e.Status, http.StatusText(e.Status))
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if hint != "" {
		msg += " (" + hint + ")"
	}
	return msg
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// client sends authenticated requests to one provider API.
type client struct {
	provider accounts.Provider
	base     *url.URL
	token    string
	// auth sets the authentication header of a request.
	auth func(r *http.Request)
	http *http.Client
}

func newClient(p accounts.Provider, apiBase, token string, auth func(*http.Request), hc *http.Client) (*client, error) {
	u, err := url.Parse(apiBase)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid %s API address %q", p.Label(), apiBase)
	}
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	c := &http.Client{Timeout: DefaultTimeout}
	if hc != nil {
		cp := *hc
		c = &cp
		if c.Timeout == 0 {
			c.Timeout = DefaultTimeout
		}
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirect }
	return &client{provider: p, base: u, token: token, auth: auth, http: c}, nil
}

// checkScheme allows https, and plain http only to a loopback address.
func checkScheme(u *url.URL) error {
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" {
		h := u.Hostname()
		if ip := net.ParseIP(h); (ip != nil && ip.IsLoopback()) || h == "localhost" {
			return nil
		}
	}
	return fmt.Errorf("refusing to send a token to %s://%s: only https is allowed", u.Scheme, u.Host)
}

// endpoint resolves path (with optional query) against the API root.
func (c *client) endpoint(path string, query url.Values) string {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	u.RawPath = ""
	if query != nil {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

// sameOrigin reports whether raw is on the API's scheme and host, so that
// the token may be sent there.
func (c *client) sameOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid address from %s", c.provider.Label())
	}
	if u.Scheme != c.base.Scheme || !strings.EqualFold(u.Host, c.base.Host) || u.User != nil {
		return nil, fmt.Errorf("refusing to send the %s token to %s://%s, which is not the account's API address", c.provider.Label(), u.Scheme, u.Host)
	}
	return u, nil
}

// do sends a request and decodes a JSON response into out (if not nil). It
// returns the response headers. Any error status becomes an *APIError.
func (c *client) do(ctx context.Context, method, rawURL string, body, out any) (http.Header, error) {
	u, err := c.sameOrigin(rawURL)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, c.scrub(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "rossh")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c.auth(req)

	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return nil, fmt.Errorf("%s: %w", c.provider.Label(), errRedirect)
		}
		return nil, fmt.Errorf("%s request failed: %w", c.provider.Label(), c.scrub(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return resp.Header, fmt.Errorf("read the %s response: %w", c.provider.Label(), c.scrub(err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.Header, c.apiError(resp, data)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.Header, fmt.Errorf("unexpected %s response: %w", c.provider.Label(), c.scrub(err))
		}
	}
	return resp.Header, nil
}

// scrub returns err with its text cleared of the token. The original error
// is dropped, so no wrapped value can carry the token further.
func (c *client) scrub(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	clean := secrets.Redact(msg, c.token)
	if clean == msg {
		return err
	}
	return errors.New(clean)
}

func (c *client) apiError(resp *http.Response, body []byte) error {
	e := &APIError{Provider: c.provider, Status: resp.StatusCode, Message: secrets.Redact(errorMessage(body), c.token)}
	h := resp.Header
	// GitHub signals its primary limit with X-RateLimit-Remaining: 0 and
	// its secondary limit with Retry-After, both on a 403.
	limited403 := resp.StatusCode == http.StatusForbidden && (h.Get("X-RateLimit-Remaining") == "0" || h.Get("Retry-After") != "")
	if resp.StatusCode == http.StatusTooManyRequests || limited403 {
		e.RateLimited = true
		if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
			e.RetryAfter = time.Duration(s) * time.Second
		} else if r, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			if d := time.Until(time.Unix(r, 0)); d > 0 {
				e.RetryAfter = d
			}
		}
	}
	return e
}

// errorMessage extracts a short explanation from an error body: GitHub and
// GitLab {"message": ...} (a string, or a map of field errors), an OAuth
// style {"error": "code", "error_description": ...} (GitLab names the
// missing fine-grained permission there), Bitbucket {"error": {"message":
// ...}}, or the start of a plain-text body.
func errorMessage(body []byte) string {
	var v struct {
		Message     any    `json:"message"`
		Error       any    `json:"error"`
		Description string `json:"error_description"`
	}
	if json.Unmarshal(body, &v) == nil {
		if s := flatten(v.Message); s != "" {
			return clip(s)
		}
		if m, ok := v.Error.(map[string]any); ok {
			if s := flatten(m["message"]); s != "" {
				return clip(s)
			}
		}
		if s, ok := v.Error.(string); ok && s != "" {
			if d := strings.TrimSpace(v.Description); d != "" {
				s += ": " + d
			}
			return clip(s)
		}
		return ""
	}
	s := strings.TrimSpace(string(body))
	if strings.HasPrefix(s, "<") {
		return "" // an HTML error page
	}
	return clip(s)
}

func flatten(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []any:
		var parts []string
		for _, x := range t {
			if s := flatten(x); s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "; ")
	case map[string]any:
		var parts []string
		for k, x := range t {
			if s := flatten(x); s != "" {
				parts = append(parts, k+" "+s)
			}
		}
		return strings.Join(parts, "; ")
	}
	return ""
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}

// nextLink returns the rel="next" URL of a Link header, or "".
func nextLink(h http.Header) string {
	for _, v := range h.Values("Link") {
		for part := range strings.SplitSeq(v, ",") {
			segs := strings.Split(part, ";")
			if len(segs) < 2 {
				continue
			}
			target := strings.TrimSpace(segs[0])
			if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
				continue
			}
			for _, p := range segs[1:] {
				p = strings.TrimSpace(p)
				if p == `rel="next"` || p == "rel=next" {
					return target[1 : len(target)-1]
				}
			}
		}
	}
	return ""
}

// parsePublicKey normalizes an authorized_keys-form key and returns its
// SHA256 fingerprint. A key that does not parse is returned as given with
// an empty fingerprint.
func parsePublicKey(s string) (normalized, fingerprint string) {
	s = strings.TrimSpace(s)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return s, ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
}

// WithType returns k with its Type and Bits filled in from its public key.
func WithType(k Key) Key {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil {
		return k
	}
	t, bits, _ := keys.Classify(pub)
	k.Type, k.Bits = string(t), bits
	return k
}
