package gitprov

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
)

const testToken = "ghp_TESTTOKEN_never_leak_0123456789"

// fakeGitHub is an in-memory GitHub /user/keys API. Every handled request
// is appended to log (shared with the fake verifier), so tests can check
// the order of operations.
type fakeGitHub struct {
	t      *testing.T
	mu     sync.Mutex
	keys   []githubKey
	nextID int64
	log    *opLog
	// failAdd / failDelete make those calls fail with the given status;
	// the error body quotes the token, to prove it is redacted.
	failAdd    int
	failDelete int
	// goneOnDelete deletes the key but answers 404, as if another client
	// deleted it first.
	goneOnDelete bool
	// pageSize splits the list into pages linked with Link headers.
	pageSize int
	// badAuth counts requests without the expected Authorization header.
	badAuth int
}

type opLog struct {
	mu  sync.Mutex
	ops []string
}

func (l *opLog) add(op string) {
	l.mu.Lock()
	l.ops = append(l.ops, op)
	l.mu.Unlock()
}

func (l *opLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.ops...)
}

func (l *opLog) String() string { return strings.Join(l.get(), " ") }

func newFakeGitHub(t *testing.T, log *opLog) (*fakeGitHub, *httptest.Server) {
	f := &fakeGitHub{t: t, nextID: 100, log: log}
	ts := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(ts.Close)
	return f, ts
}

func (f *fakeGitHub) addKey(title, key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	f.keys = append(f.keys, githubKey{ID: f.nextID, Title: title, Key: key, CreatedAt: time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)})
	return strconv.FormatInt(f.nextID, 10)
}

func (f *fakeGitHub) fingerprints() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, k := range f.keys {
		_, fp := parsePublicKey(k.Key)
		out = append(out, fp)
	}
	return out
}

func (f *fakeGitHub) titles() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, k := range f.keys {
		out = append(out, k.Title)
	}
	return out
}

func (f *fakeGitHub) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		f.mu.Lock()
		f.badAuth++
		f.mu.Unlock()
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v3")
	switch {
	case r.Method == http.MethodGet && path == "/user":
		f.log.add("identity")
		json.NewEncoder(w).Encode(map[string]string{"login": "octocat"})
	case r.Method == http.MethodGet && path == "/user/keys":
		f.log.add("list")
		f.mu.Lock()
		keys := append([]githubKey(nil), f.keys...)
		size := f.pageSize
		f.mu.Unlock()
		if size > 0 {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page < 1 {
				page = 1
			}
			start := min((page-1)*size, len(keys))
			end := min(start+size, len(keys))
			if end < len(keys) {
				next := fmt.Sprintf("https://%s%s?page=%d&per_page=%d", r.Host, r.URL.Path, page+1, size)
				w.Header().Set("Link", fmt.Sprintf(`<%s>; rel="next", <https://%s/x>; rel="last"`, next, r.Host))
			}
			keys = keys[start:end]
		}
		json.NewEncoder(w).Encode(keys)
	case r.Method == http.MethodPost && path == "/user/keys":
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		f.log.add("add")
		if f.failAdd != 0 {
			w.WriteHeader(f.failAdd)
			fmt.Fprintf(w, `{"message":"key is invalid for token %s"}`, testToken)
			return
		}
		id := f.addKey(body["title"], body["key"])
		n, _ := strconv.ParseInt(id, 10, 64)
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(githubKey{ID: n, Title: body["title"], Key: body["key"]})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/user/keys/"):
		id := strings.TrimPrefix(path, "/user/keys/")
		f.log.add("delete:" + id)
		if f.failDelete != 0 {
			w.WriteHeader(f.failDelete)
			fmt.Fprintf(w, `{"message":"cannot delete with %s"}`, testToken)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		for i, k := range f.keys {
			if strconv.FormatInt(k.ID, 10) == id {
				f.keys = append(f.keys[:i], f.keys[i+1:]...)
				if f.goneOnDelete {
					http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	default:
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	}
}

// githubAccount returns an account pointing at ts (GitHub Enterprise
// style, so the API is under /api/v3).
func githubAccount(ts *httptest.Server) accounts.Account {
	return accounts.Account{ID: "0123456789abcdef", Provider: accounts.GitHub, Name: "Work GitHub", BaseURL: ts.URL}
}

func newTestGitHub(t *testing.T, ts *httptest.Server) Provider {
	t.Helper()
	p, err := New(githubAccount(ts), testToken, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeVerifier stands in for the SSH login. It logs "verify" and fails
// while failures > 0 (or always with permanent errors when perm is set).
type fakeVerifier struct {
	log      *opLog
	mu       sync.Mutex
	failures int
	perm     bool
	calls    int
	// want is the fingerprint the verifier must be given.
	want string
	t    *testing.T
	ep   Endpoint
}

func (v *fakeVerifier) VerifyKey(ctx context.Context, ep Endpoint, signer ssh.Signer) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls++
	v.ep = ep
	v.log.add("verify")
	if got := ssh.FingerprintSHA256(signer.PublicKey()); v.want != "" && got != v.want {
		v.t.Errorf("verifier got key %s, want the new key %s", got, v.want)
	}
	if v.perm {
		return Permanent(fmt.Errorf("host key mismatch for %s", ep.Host))
	}
	if v.failures > 0 {
		v.failures--
		return fmt.Errorf("ssh: unable to authenticate, attempted methods [none publickey]")
	}
	return nil
}

// testKey is a generated key pair.
type testKey struct {
	signer ssh.Signer
	line   string // authorized_keys form with a comment
	fp     string
}

func newTestKey(t *testing.T, comment string) testKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
	return testKey{signer: s, line: line, fp: ssh.FingerprintSHA256(s.PublicKey())}
}
