package cloud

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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/secrets"
)

// maxBody bounds how much of a response is read.
const maxBody = 8 << 20

// maxPages bounds pagination, against a provider that never ends a list.
const maxPages = 50

// errRedirect stops a redirect; credentials must not follow it.
var errRedirect = errors.New("the provider answered with a redirect, which rossh does not follow")

// hardened returns a copy of hc (or a default client) that never follows
// redirects and has a timeout.
func hardened(hc *http.Client) *http.Client {
	c := &http.Client{Timeout: DefaultTimeout}
	if hc != nil {
		cp := *hc
		c = &cp
		if c.Timeout == 0 {
			c.Timeout = DefaultTimeout
		}
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirect }
	return c
}

// checkScheme allows https, and plain http only to a loopback address
// (tests).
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
	return fmt.Errorf("refusing to send credentials to %s://%s: only https is allowed", u.Scheme, u.Host)
}

// jsonClient sends bearer-token requests to one JSON API (Hetzner,
// DigitalOcean). Every request stays on the API's origin.
type jsonClient struct {
	provider accounts.Provider
	base     *url.URL
	token    string
	http     *http.Client
}

func newJSONClient(p accounts.Provider, apiBase, token string, hc *http.Client) (*jsonClient, error) {
	u, err := url.Parse(apiBase)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid %s API address %q", p.Label(), apiBase)
	}
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	return &jsonClient{provider: p, base: u, token: token, http: hardened(hc)}, nil
}

// do sends a request to path (relative to the API root, with an optional
// query) and decodes a JSON response into out (if not nil). Any error
// status becomes an *APIError.
func (c *jsonClient) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := *c.base
	u.Path = strings.TrimRight(c.base.Path, "/") + path
	u.RawPath = ""
	if query != nil {
		u.RawQuery = query.Encode()
	}
	// The address is built from the fixed API root; this is a last check.
	if u.Scheme != c.base.Scheme || !strings.EqualFold(u.Host, c.base.Host) {
		return fmt.Errorf("refusing to send the %s token outside its API address", c.provider.Label())
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return c.scrub(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "rossh")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)

	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return fmt.Errorf("%s: %w", c.provider.Label(), errRedirect)
		}
		return fmt.Errorf("%s request failed: %w", c.provider.Label(), c.scrub(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("read the %s response: %w", c.provider.Label(), c.scrub(err))
	}
	if len(data) > maxBody {
		return fmt.Errorf("the %s response is larger than %d MiB", c.provider.Label(), maxBody>>20)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return c.apiError(resp, data)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("unexpected %s response: %w", c.provider.Label(), c.scrub(err))
		}
	}
	return nil
}

// scrub returns err with its text cleared of the token. The original error
// is dropped when it quoted the token, so no wrapped value can carry it.
func (c *jsonClient) scrub(err error) error {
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

func (c *jsonClient) apiError(resp *http.Response, body []byte) error {
	code, msg := errorBody(body)
	e := &APIError{Provider: c.provider, Status: resp.StatusCode, Code: code, Message: secrets.Redact(msg, c.token)}
	if resp.StatusCode == http.StatusTooManyRequests {
		e.RateLimited = true
		h := resp.Header
		if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
			e.RetryAfter = time.Duration(s) * time.Second
		} else {
			// Hetzner: RateLimit-Reset; DigitalOcean: Ratelimit-Reset.
			// Both are Unix times.
			if r, err := strconv.ParseInt(h.Get("RateLimit-Reset"), 10, 64); err == nil {
				if d := time.Until(time.Unix(r, 0)); d > 0 {
					e.RetryAfter = d
				}
			}
		}
	}
	return e
}

// errorBody extracts the code and explanation of an error body: Hetzner
// {"error": {"code", "message"}}, DigitalOcean {"id", "message"}.
func errorBody(body []byte) (code, msg string) {
	var v struct {
		ID      string `json:"id"`
		Message string `json:"message"`
		Error   *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &v) == nil {
		if v.Error != nil {
			return v.Error.Code, clip(v.Error.Message)
		}
		return v.ID, clip(v.Message)
	}
	s := strings.TrimSpace(string(body))
	if strings.HasPrefix(s, "<") {
		return "", ""
	}
	return "", clip(s)
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
