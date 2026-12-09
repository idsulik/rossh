package gitprov

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/idsulik/rossh/internal/accounts"
)

// ---- GitHub ----

func TestGitHubListAddDeleteIdentity(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	gh.pageSize = 2
	k1, k2, k3 := newTestKey(t, "a"), newTestKey(t, "b"), newTestKey(t, "c")
	gh.addKey("one", k1.line)
	gh.addKey("two", k2.line)
	gh.addKey("three", k3.line)
	gh.addKey("broken", "not-a-key")
	p := newTestGitHub(t, ts)
	ctx := context.Background()

	if login, err := p.Identity(ctx); err != nil || login != "octocat" {
		t.Fatalf("Identity = %q, %v", login, err)
	}
	keys, err := p.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 4 {
		t.Fatalf("listed %d keys over pages, want 4: %+v", len(keys), keys)
	}
	if keys[0].Fingerprint != k1.fp || keys[0].Title != "one" || keys[0].ID == "" || keys[0].CreatedAt.IsZero() {
		t.Fatalf("first key = %+v", keys[0])
	}
	if strings.Contains(keys[0].PublicKey, " a") {
		t.Fatalf("public key not normalized: %q", keys[0].PublicKey)
	}
	if keys[3].Fingerprint != "" {
		t.Fatalf("unparsable key got fingerprint %q", keys[3].Fingerprint)
	}
	if n := strings.Count(log.String(), "list"); n != 2 {
		t.Fatalf("list requests = %d, want 2 pages", n)
	}

	k4 := newTestKey(t, "d")
	added, err := p.AddKey(ctx, "four", k4.line)
	if err != nil || added.Fingerprint != k4.fp || added.Title != "four" || added.ID == "" {
		t.Fatalf("AddKey = %+v, %v", added, err)
	}
	if err := p.DeleteKey(ctx, added.ID); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(gh.fingerprints(), k4.fp) {
		t.Fatal("key not deleted")
	}
	if err := p.DeleteKey(ctx, added.ID); !IsStatus(err, http.StatusNotFound) {
		t.Fatalf("deleting again: %v, want 404", err)
	}
	if err := p.DeleteKey(ctx, "../user"); err == nil {
		t.Fatal("accepted a non-numeric key ID")
	}
	if gh.badAuth != 0 {
		t.Fatalf("%d requests without the token", gh.badAuth)
	}
	if ep := p.SSHEndpoint(); ep.Host != "127.0.0.1" || ep.User != "git" {
		t.Fatalf("endpoint = %+v", ep)
	}
}

func TestGitHubErrorsNeverContainToken(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"message":"Bad credentials: %s"}`, r.Header.Get("Authorization"))
	}))
	defer ts.Close()
	p := newTestGitHub(t, ts)
	_, err := p.ListKeys(context.Background())
	if !IsStatus(err, http.StatusUnauthorized) {
		t.Fatalf("err = %v, want 401", err)
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("error quotes the token: %v", err)
	}
	if !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("error lacks a hint: %v", err)
	}
}

func TestGitHubRateLimit(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"message":"API rate limit exceeded"}`)
	}))
	defer ts.Close()
	_, err := newTestGitHub(t, ts).ListKeys(context.Background())
	var ae *APIError
	if !errors.As(err, &ae) || !ae.RateLimited || ae.RetryAfter.Seconds() != 42 {
		t.Fatalf("err = %#v", err)
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Fatalf("message = %v", err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hits int
	var mu sync.Mutex
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer other.Close()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}))
	defer ts.Close()
	_, err := newTestGitHub(t, ts).ListKeys(context.Background())
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("err = %v, want a redirect refusal", err)
	}
	if hits != 0 {
		t.Fatal("the redirect target was contacted")
	}
}

func TestPaginationToAnotherHostIsRefused(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<https://evil.example.com/user/keys?page=2>; rel="next"`)
		fmt.Fprint(w, `[]`)
	}))
	defer ts.Close()
	_, err := newTestGitHub(t, ts).ListKeys(context.Background())
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("err = %v, want a refusal", err)
	}
}

func TestPlainHTTPIsRefusedExceptLoopback(t *testing.T) {
	if _, err := newGitHub("http://ghe.example.com/api/v3", testToken, Endpoint{}, nil); err == nil {
		t.Fatal("accepted plain http to a remote host")
	}
	if _, err := newGitHub("http://127.0.0.1:1/api/v3", testToken, Endpoint{}, nil); err != nil {
		t.Fatalf("loopback http refused: %v", err)
	}
}

func TestAPIAddressesAndEndpoints(t *testing.T) {
	cases := []struct {
		a   accounts.Account
		api string
		ep  string
	}{
		{accounts.Account{Provider: accounts.GitHub}, "https://api.github.com", "git@github.com"},
		{accounts.Account{Provider: accounts.GitHub, BaseURL: "https://ghe.example.com"}, "https://ghe.example.com/api/v3", "git@ghe.example.com"},
		{accounts.Account{Provider: accounts.GitHub, BaseURL: "https://octo.ghe.com"}, "https://api.octo.ghe.com", "git@octo.ghe.com"},
		{accounts.Account{Provider: accounts.GitLab}, "https://gitlab.com/api/v4", "git@gitlab.com"},
		{accounts.Account{Provider: accounts.GitLab, BaseURL: "https://git.example.com/gitlab", SSHHost: "ssh.example.com:2222"}, "https://git.example.com/gitlab/api/v4", "git@ssh.example.com:2222"},
		{accounts.Account{Provider: accounts.Bitbucket, Username: "me@example.com"}, bitbucketAPI, "git@bitbucket.org"},
	}
	for _, c := range cases {
		var api string
		switch c.a.Provider {
		case accounts.GitHub:
			api = githubAPI(c.a.BaseURL)
		case accounts.GitLab:
			api = gitlabAPI(c.a.BaseURL)
		default:
			api = bitbucketAPI
		}
		ep, err := SSHEndpointOf(c.a)
		if err != nil || api != c.api || ep.String() != c.ep {
			t.Errorf("%+v: api %q endpoint %q (%v); want %q %q", c.a, api, ep, err, c.api, c.ep)
		}
	}
}

func TestNewRequiresToken(t *testing.T) {
	if _, err := New(accounts.Account{Provider: accounts.GitHub}, " ", nil); err == nil {
		t.Fatal("accepted an empty token")
	}
}

// ---- GitLab ----

type fakeGitLab struct {
	mu      sync.Mutex
	keys    []gitlabKey
	nextID  int64
	log     *opLog
	usageIn []string // usage_type of every added key
	badAuth int
}

func newFakeGitLab(t *testing.T, log *opLog) (*fakeGitLab, *httptest.Server) {
	f := &fakeGitLab{nextID: 10, log: log}
	ts := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(ts.Close)
	return f, ts
}

func gitlabAccount(ts *httptest.Server) accounts.Account {
	return accounts.Account{ID: "fedcba9876543210", Provider: accounts.GitLab, Name: "GitLab", BaseURL: ts.URL}
}

func (f *fakeGitLab) add(title, key, usage string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	f.keys = append(f.keys, gitlabKey{ID: f.nextID, Title: title, Key: key, UsageType: usage})
	return strconv.FormatInt(f.nextID, 10)
}

func (f *fakeGitLab) usage(id string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.keys {
		if strconv.FormatInt(k.ID, 10) == id {
			return k.UsageType
		}
	}
	return ""
}

func (f *fakeGitLab) lastUsage() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.usageIn) == 0 {
		return ""
	}
	return f.usageIn[len(f.usageIn)-1]
}

func (f *fakeGitLab) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("PRIVATE-TOKEN") != testToken || r.Header.Get("Authorization") != "" {
		f.mu.Lock()
		f.badAuth++
		f.mu.Unlock()
		http.Error(w, `{"message":"401 Unauthorized"}`, http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v4")
	switch {
	case r.Method == http.MethodGet && path == "/user":
		json.NewEncoder(w).Encode(map[string]string{"username": "gl-user"})
	case r.Method == http.MethodGet && path == "/user/keys":
		f.log.add("list")
		f.mu.Lock()
		keys := append([]gitlabKey(nil), f.keys...)
		f.mu.Unlock()
		// One key per page, linked with X-Next-Page only.
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		if page < len(keys) {
			w.Header().Set("X-Next-Page", strconv.Itoa(page+1))
		}
		if page <= len(keys) {
			keys = keys[page-1 : page]
		} else {
			keys = nil
		}
		json.NewEncoder(w).Encode(keys)
	case r.Method == http.MethodPost && path == "/user/keys":
		f.log.add("add")
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.usageIn = append(f.usageIn, body["usage_type"])
		f.mu.Unlock()
		id := f.add(body["title"], body["key"], body["usage_type"])
		n, _ := strconv.ParseInt(id, 10, 64)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(gitlabKey{ID: n, Title: body["title"], Key: body["key"], UsageType: body["usage_type"]})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/user/keys/"):
		id := strings.TrimPrefix(path, "/user/keys/")
		f.log.add("delete:" + id)
		f.mu.Lock()
		defer f.mu.Unlock()
		for i, k := range f.keys {
			if strconv.FormatInt(k.ID, 10) == id {
				f.keys = append(f.keys[:i], f.keys[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		http.Error(w, `{"message":"404 Not found"}`, http.StatusNotFound)
	default:
		http.Error(w, `{"message":"404 Not found"}`, http.StatusNotFound)
	}
}

func TestGitLabListSkipsSigningKeysAndFollowsPages(t *testing.T) {
	log := &opLog{}
	gl, ts := newFakeGitLab(t, log)
	a, b, c, d := newTestKey(t, "a"), newTestKey(t, "b"), newTestKey(t, "c"), newTestKey(t, "d")
	gl.add("auth", a.line, "auth")
	gl.add("signing", b.line, gitlabSigning)
	gl.add("both", c.line, gitlabAuthAndSigning)
	gl.add("old gitlab", d.line, "")
	p, err := New(gitlabAccount(ts), testToken, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if u, err := p.Identity(ctx); err != nil || u != "gl-user" {
		t.Fatalf("Identity = %q, %v", u, err)
	}
	keys, err := p.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var titles []string
	for _, k := range keys {
		titles = append(titles, k.Title)
	}
	if !slices.Equal(titles, []string{"auth", "both", "old gitlab"}) {
		t.Fatalf("titles = %v", titles)
	}
	if !keys[1].AlsoSigning || keys[0].AlsoSigning {
		t.Fatalf("AlsoSigning flags wrong: %+v", keys)
	}
	if n := strings.Count(log.String(), "list"); n != 4 {
		t.Fatalf("list requests = %d, want 4", n)
	}
	k, err := p.AddKey(ctx, "new", newTestKey(t, "e").line)
	if err != nil || k.ID == "" {
		t.Fatalf("AddKey = %+v, %v", k, err)
	}
	if gl.lastUsage() != "auth" {
		t.Fatalf("usage_type = %q", gl.lastUsage())
	}
	if err := p.DeleteKey(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if gl.badAuth != 0 {
		t.Fatalf("%d requests without the token", gl.badAuth)
	}
}

// ---- Bitbucket ----

const bbUUID = "{a1b2c3d4-0000-1111-2222-333344445555}"

type fakeBitbucket struct {
	mu      sync.Mutex
	keys    []bitbucketKey
	n       int
	log     *opLog
	badAuth int
}

func (f *fakeBitbucket) serve(w http.ResponseWriter, r *http.Request) {
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("me@example.com:"+testToken))
	if r.Header.Get("Authorization") != want {
		f.mu.Lock()
		f.badAuth++
		f.mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"type":"error","error":{"message":"Invalid credentials"}}`)
		return
	}
	keysPath := "/2.0/users/" + bbUUID + "/ssh-keys"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/2.0/user":
		f.log.add("user")
		json.NewEncoder(w).Encode(map[string]string{"uuid": bbUUID, "nickname": "bb-user", "display_name": "BB User"})
	case r.Method == http.MethodGet && r.URL.Path == keysPath:
		f.log.add("list")
		f.mu.Lock()
		keys := append([]bitbucketKey(nil), f.keys...)
		f.mu.Unlock()
		resp := map[string]any{}
		if r.URL.Query().Get("page") == "" && len(keys) > 1 {
			resp["values"] = keys[:1]
			resp["next"] = "https://" + r.Host + keysPath + "?page=2"
		} else if r.URL.Query().Get("page") == "2" {
			resp["values"] = keys[1:]
		} else {
			resp["values"] = keys
		}
		json.NewEncoder(w).Encode(resp)
	case r.Method == http.MethodPost && r.URL.Path == keysPath:
		f.log.add("add")
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.n++
		k := bitbucketKey{UUID: fmt.Sprintf("{00000000-0000-0000-0000-%012d}", f.n), Key: body["key"], Label: body["label"]}
		f.keys = append(f.keys, k)
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(k)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, keysPath+"/"):
		id := strings.TrimPrefix(r.URL.Path, keysPath+"/")
		f.log.add("delete:" + id)
		f.mu.Lock()
		defer f.mu.Unlock()
		for i, k := range f.keys {
			if k.UUID == id {
				f.keys = append(f.keys[:i], f.keys[i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestBitbucketListAddDelete(t *testing.T) {
	log := &opLog{}
	f := &fakeBitbucket{log: log}
	ts := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	defer ts.Close()
	a, b := newTestKey(t, "a"), newTestKey(t, "b")
	f.keys = []bitbucketKey{
		{UUID: "{11111111-0000-0000-0000-000000000001}", Key: a.line, Label: "first"},
		{UUID: "{11111111-0000-0000-0000-000000000002}", Key: b.line, Label: "second"},
	}
	p, err := newBitbucket(ts.URL+"/2.0", "me@example.com", testToken, Endpoint{Host: "bitbucket.org", User: "git"}, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if u, err := p.Identity(ctx); err != nil || u != "bb-user" {
		t.Fatalf("Identity = %q, %v", u, err)
	}
	keys, err := p.ListKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0].Fingerprint != a.fp || keys[1].Title != "second" {
		t.Fatalf("keys = %+v", keys)
	}
	c := newTestKey(t, "c")
	k, err := p.AddKey(ctx, "third", c.line)
	if err != nil || k.Fingerprint != c.fp {
		t.Fatalf("AddKey = %+v, %v", k, err)
	}
	if err := p.DeleteKey(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteKey(ctx, "../../user"); err == nil {
		t.Fatal("accepted an invalid key ID")
	}
	if n := strings.Count(log.String(), "user"); n != 1 {
		t.Fatalf("user lookups = %d, want 1 (cached): %s", n, log)
	}
	if f.badAuth != 0 {
		t.Fatalf("%d requests without the right credentials", f.badAuth)
	}
}

func TestBitbucketErrorMessage(t *testing.T) {
	f := &fakeBitbucket{log: &opLog{}}
	ts := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	defer ts.Close()
	p, err := newBitbucket(ts.URL+"/2.0", "me@example.com", "wrong-token", Endpoint{}, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.ListKeys(context.Background())
	if !IsStatus(err, http.StatusUnauthorized) || !strings.Contains(err.Error(), "Invalid credentials") {
		t.Fatalf("err = %v", err)
	}
}

func TestGitLabGranularScopeErrorNamesPermission(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"insufficient_granular_scope","error_description":"Access denied: Your Personal Access Token lacks the required permissions: [User: Read]."}`))
	}))
	defer ts.Close()
	p, err := New(gitlabAccount(ts), testToken, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Identity(context.Background())
	if !IsStatus(err, http.StatusForbidden) {
		t.Fatalf("err = %v, want 403", err)
	}
	for _, want := range []string{"[User: Read]", "under User permissions, SSH Key: Create, Read and Delete, and User: Read"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to contain %q", err, want)
		}
	}
}
