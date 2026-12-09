package gitprov

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// GitHubBase is where the public keys of GitHub users are published, as
// <GitHubBase>/<login>.keys.
const GitHubBase = "https://github.com"

// GitHubKeysTimeout bounds the request for a user's public keys when the
// client has no timeout of its own.
const GitHubKeysTimeout = 15 * time.Second

// maxKeysBody bounds the size of a <login>.keys response. GitHub lists a
// user's keys one per line; even many RSA keys fit easily.
const maxKeysBody = 256 << 10

var (
	// ErrNoSuchGitHubUser is returned by GitHubUserKeys when GitHub has no
	// user with the login.
	ErrNoSuchGitHubUser = errors.New("no such GitHub user")
	// ErrNoPublicKeys is returned by GitHubUserKeys when the user has no
	// public keys on GitHub.
	ErrNoPublicKeys = errors.New("this user has no public keys")
)

// githubLoginRe is GitHub's rule for logins: letters, digits and hyphens,
// starting with a letter or digit, at most 39 characters.
var githubLoginRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)

// ValidGitHubLogin reports whether login can be a GitHub login.
func ValidGitHubLogin(login string) bool {
	return githubLoginRe.MatchString(login)
}

// GitHubUserKeys fetches the public SSH keys GitHub publishes for login, as
// authorized_keys lines (blank lines dropped). It sends no token or cookie.
// base is GitHubBase, or a loopback http address in tests; the request is
// pinned to its origin, redirects are refused, the body is capped and the
// request is bounded by hc's timeout (GitHubKeysTimeout if it has none). hc
// may be nil.
func GitHubUserKeys(ctx context.Context, hc *http.Client, base, login string) ([]string, error) {
	if !ValidGitHubLogin(login) {
		return nil, errors.New("not a valid GitHub login: use letters, digits and single hyphens, at most 39 characters, not starting with a hyphen")
	}
	if base == "" {
		base = GitHubBase
	}
	b, err := url.Parse(base)
	if err != nil || b.Host == "" || b.User != nil {
		return nil, fmt.Errorf("invalid GitHub address %q", base)
	}
	if err := checkPublicScheme(b); err != nil {
		return nil, err
	}
	u := *b
	u.Path = strings.TrimRight(b.Path, "/") + "/" + login + ".keys"
	u.RawPath, u.RawQuery, u.Fragment = "", "", ""
	if u.Scheme != b.Scheme || !strings.EqualFold(u.Host, b.Host) {
		return nil, errors.New("refusing a request outside the GitHub address")
	}

	c := &http.Client{Timeout: GitHubKeysTimeout}
	if hc != nil {
		cp := *hc
		c = &cp
		if c.Timeout == 0 {
			c.Timeout = GitHubKeysTimeout
		}
	}
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return errRedirect }

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "rossh")
	resp, err := c.Do(req)
	if err != nil {
		if errors.Is(err, errRedirect) {
			return nil, fmt.Errorf("GitHub: %w", errRedirect)
		}
		return nil, fmt.Errorf("GitHub request failed: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNoSuchGitHubUser
	case resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0"):
		return nil, errors.New("GitHub rate limit reached; try again later")
	case resp.StatusCode < 200 || resp.StatusCode > 299:
		return nil, fmt.Errorf("GitHub answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxKeysBody+1))
	if err != nil {
		return nil, fmt.Errorf("read the GitHub response: %w", err)
	}
	if len(data) > maxKeysBody {
		return nil, fmt.Errorf("the GitHub response is larger than %d KiB, which is more than a list of public keys can be", maxKeysBody>>10)
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), maxKeysBody+1)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read the GitHub response: %w", err)
	}
	if len(lines) == 0 {
		return nil, ErrNoPublicKeys
	}
	return lines, nil
}

// checkPublicScheme allows https, and plain http only to a loopback address
// (tests), like checkScheme, for requests that carry no token.
func checkPublicScheme(u *url.URL) error {
	if err := checkScheme(u); err != nil {
		return fmt.Errorf("refusing to fetch from %s://%s: only https is allowed", u.Scheme, u.Host)
	}
	return nil
}
