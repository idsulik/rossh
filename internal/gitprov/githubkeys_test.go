package gitprov

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testKeys = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMBPyhj1EPg0j85JnReLtP5xoOt1jZuNvlk0KbMH9gnt\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+rURAHhd7sQWfxOIpbQ8TQV7saHNa1JCzFG4VAVPdF\n"

func TestGitHubUserKeys(t *testing.T) {
	var gotPath, gotAuth, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotAuth, gotCookie = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Cookie")
		switch r.URL.Path {
		case "/octo-cat.keys":
			w.Write([]byte(testKeys))
		case "/empty.keys":
			w.Write([]byte("\n  \n"))
		case "/moved.keys":
			http.Redirect(w, r, "https://evil.example/octo-cat.keys", http.StatusFound)
		case "/huge.keys":
			w.Write([]byte(strings.Repeat("a", maxKeysBody+10)))
		case "/limited.keys":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/broken.keys":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()

	lines, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "octo-cat")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+") {
		t.Errorf("lines %q", lines)
	}
	if gotPath != "/octo-cat.keys" || gotAuth != "" || gotCookie != "" {
		t.Errorf("request path %q auth %q cookie %q", gotPath, gotAuth, gotCookie)
	}

	if _, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "nobody"); !errors.Is(err, ErrNoSuchGitHubUser) || err.Error() != "no such GitHub user" {
		t.Errorf("404: %v", err)
	}
	if _, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "empty"); !errors.Is(err, ErrNoPublicKeys) || err.Error() != "this user has no public keys" {
		t.Errorf("empty: %v", err)
	}
	if _, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "moved"); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("redirect: %v", err)
	}
	if _, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "huge"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized: %v", err)
	}
	if _, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "limited"); err == nil || !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("rate limit: %v", err)
	}
	if _, err := GitHubUserKeys(ctx, srv.Client(), srv.URL, "broken"); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("500: %v", err)
	}
}

func TestGitHubUserKeysValidatesLogin(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Write([]byte(testKeys))
	}))
	defer srv.Close()
	for _, bad := range []string{
		"", "-octocat", "octo cat", "octo/cat", "../etc/passwd", "octo.cat", "octo_cat", "octocat?x=1", "octo%2Fcat",
		strings.Repeat("a", 40), "octocat\n", "ü",
	} {
		if ValidGitHubLogin(bad) {
			t.Errorf("ValidGitHubLogin(%q) = true", bad)
		}
		if _, err := GitHubUserKeys(context.Background(), srv.Client(), srv.URL, bad); err == nil {
			t.Errorf("GitHubUserKeys(%q) accepted", bad)
		}
	}
	for _, good := range []string{"a", "octocat", "Octo-Cat", "a1", strings.Repeat("a", 39), "x-y-z"} {
		if !ValidGitHubLogin(good) {
			t.Errorf("ValidGitHubLogin(%q) = false", good)
		}
	}
	if requests != 0 {
		t.Errorf("%d requests for invalid logins", requests)
	}
}

func TestGitHubUserKeysRefusesPlainHTTP(t *testing.T) {
	for _, base := range []string{"http://github.com", "ftp://github.com", "https://user:pw@github.com", "not a url"} {
		if _, err := GitHubUserKeys(context.Background(), nil, base, "octocat"); err == nil {
			t.Errorf("base %q accepted", base)
		}
	}
}
