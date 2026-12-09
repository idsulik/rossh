package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
)

// These tests run the real backend's account and Git replacement code
// against an httptest GitHub API, an in-memory secret store and a fake SSH
// verifier. Nothing touches ~/.ssh, ssh-agent, the OS secret store or any
// network beyond localhost.

const appToken = "ghp_APPTEST_SECRET_TOKEN_42"

type opLog struct {
	mu  sync.Mutex
	ops []string
}

func (l *opLog) add(s string) { l.mu.Lock(); l.ops = append(l.ops, s); l.mu.Unlock() }
func (l *opLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.ops, " ")
}

// fakeGitHubAPI serves /api/v3/user and /api/v3/user/keys. Error bodies
// quote the request's Authorization header, so the tests can prove the
// token never comes back out of rossh.
type fakeGitHubAPI struct {
	mu        sync.Mutex
	keys      map[int]map[string]string // id → {"title","key"}
	order     []int
	next      int
	log       *opLog
	failAll   bool
	failCalls int
}

func (f *fakeGitHubAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll || r.Header.Get("Authorization") != "Bearer "+appToken {
		f.failCalls++
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"message":"Bad credentials (%s)"}`, r.Header.Get("Authorization"))
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v3")
	switch {
	case r.Method == http.MethodGet && path == "/user":
		fmt.Fprint(w, `{"login":"octocat"}`)
	case r.Method == http.MethodGet && path == "/user/keys":
		f.log.add("list")
		var out []map[string]any
		for _, id := range f.order {
			k := f.keys[id]
			out = append(out, map[string]any{"id": id, "title": k["title"], "key": k["key"]})
		}
		json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && path == "/user/keys":
		f.log.add("add")
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		id := f.addLocked(body["title"], body["key"])
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"id": id, "title": body["title"], "key": body["key"]})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/user/keys/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "/user/keys/"))
		f.log.add("delete:" + strconv.Itoa(id))
		if _, ok := f.keys[id]; !ok {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		delete(f.keys, id)
		for i, x := range f.order {
			if x == id {
				f.order = append(f.order[:i], f.order[i+1:]...)
				break
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	}
}

func (f *fakeGitHubAPI) addLocked(title, key string) int {
	f.next++
	if f.keys == nil {
		f.keys = map[int]map[string]string{}
	}
	f.keys[f.next] = map[string]string{"title": title, "key": key}
	f.order = append(f.order, f.next)
	return f.next
}

func (f *fakeGitHubAPI) fingerprints() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for _, k := range f.keys {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k["key"]))
		if err == nil {
			out[ssh.FingerprintSHA256(pub)] = true
		}
	}
	return out
}

type fakeVerifier struct {
	log  *opLog
	fail bool
	want string
	got  string
}

func (v *fakeVerifier) VerifyKey(_ context.Context, ep gitprov.Endpoint, s ssh.Signer) error {
	v.log.add("verify")
	v.got = ssh.FingerprintSHA256(s.PublicKey())
	if v.fail {
		return gitprov.Permanent(fmt.Errorf("ssh %s: unable to authenticate", ep))
	}
	return nil
}

type harness struct {
	t       *testing.T
	r       *realBackend
	app     *App
	api     *fakeGitHubAPI
	ts      *httptest.Server
	log     *opLog
	ver     *fakeVerifier
	secrets *secrets.Memory
	dataDir string
	jobID   string
	oldFP   string
	newFP   string
	mu      sync.Mutex
	events  []string // JSON of every emitted event payload
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, log: &opLog{}, dataDir: t.TempDir(), secrets: &secrets.Memory{}}
	h.api = &fakeGitHubAPI{log: h.log}
	h.ts = httptest.NewTLSServer(http.HandlerFunc(h.api.serve))
	t.Cleanup(h.ts.Close)
	h.ver = &fakeVerifier{log: h.log}
	sshDir := t.TempDir()
	h.r = &realBackend{
		Core: &core.Core{
			SSHDir:      sshDir,
			Keyring:     keys.NewKeyring(nil),
			Store:       &rotation.Store{Dir: filepath.Join(h.dataDir, "jobs")},
			Accounts:    &accounts.Store{Path: filepath.Join(h.dataDir, "accounts.json")},
			Removals:    &accounts.RemovalLog{Path: filepath.Join(h.dataDir, "key-removals.json")},
			Secrets:     secrets.NewManager(h.secrets),
			GitHTTP:     h.ts.Client(),
			GitVerifier: h.ver,
		},
		active: activeSet{},
		starts: map[string]*pendingStart{},
		emit: func(name string, data any) {
			b, _ := json.Marshal(data)
			h.mu.Lock()
			h.events = append(h.events, string(b))
			h.mu.Unlock()
		},
	}
	h.r.OnEvent = h.r.onEvent
	h.app = &App{b: h.r, ctx: context.Background()}

	// The old key is on the GitHub account; the new key is the live key of
	// a finalised rotation.
	_, oldLine, oldPub, err := keys.Generate(keys.KeyEd25519, 0, "me@laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	priv, newLine, newPub, err := keys.Generate(keys.KeyEd25519, 0, "me@laptop rossh 2026-12-08", nil)
	if err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(livePath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	h.oldFP, h.newFP = ssh.FingerprintSHA256(oldPub), ssh.FingerprintSHA256(newPub)
	h.ver.want = h.newFP
	h.api.addLocked("Laptop", strings.TrimSpace(string(oldLine)))
	h.jobID = "20261208T060503Z-0a1b2c3d"
	job := &rotation.Job{
		ID:                h.jobID,
		CreatedAt:         time.Date(2026, 12, 8, 6, 5, 3, 0, time.UTC),
		Kind:              rotation.JobKindRotate,
		State:             rotation.JobFinalized,
		OldKey:            rotation.KeyRef{PrivatePath: livePath, Fingerprint: h.oldFP, Type: keys.KeyEd25519},
		NewType:           keys.KeyEd25519,
		NewFingerprint:    h.newFP,
		NewAuthorizedLine: strings.TrimSpace(string(newLine)),
		Finalize:          &rotation.FinalizeRecord{LivePrivatePath: livePath},
	}
	if err := h.r.Store.Save(job); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) addAccount() AccountView {
	h.t.Helper()
	v, err := h.app.SaveAccount(AccountInput{
		Account: accounts.Account{Provider: accounts.GitHub, Name: "Work", BaseURL: h.ts.URL},
		Token:   "  " + appToken + "\n",
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return v
}

// assertNoToken checks every file in the data directory, every event and
// the given values for the token.
func (h *harness) assertNoToken(values ...any) {
	h.t.Helper()
	filepath.WalkDir(h.dataDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := os.ReadFile(p)
		if strings.Contains(string(data), appToken) {
			h.t.Errorf("%s contains the token:\n%s", p, data)
		}
		return nil
	})
	h.mu.Lock()
	for _, ev := range h.events {
		if strings.Contains(ev, appToken) {
			h.t.Errorf("an event contains the token: %s", ev)
		}
	}
	h.mu.Unlock()
	for _, v := range values {
		b, _ := json.Marshal(v)
		s := string(b)
		if err, ok := v.(error); ok && err != nil {
			s = err.Error()
		}
		if strings.Contains(s, appToken) {
			h.t.Errorf("value contains the token: %s", s)
		}
	}
}

func TestSaveAccountKeepsTokenOutOfFiles(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	if v.Token != secrets.LocationStore || v.SSHEndpoint != "git@127.0.0.1" {
		t.Fatalf("view = %+v", v)
	}
	if got, err := h.secrets.Get("github:" + v.Account.ID); err != nil || got != appToken {
		t.Fatalf("secret store holds %q, %v", got, err)
	}
	list, err := h.app.ListAccounts()
	if err != nil || len(list) != 1 {
		t.Fatalf("ListAccounts = %v, %v", list, err)
	}
	h.assertNoToken(list, v)

	// Editing without a token keeps the stored one.
	v.Account.Name = "Renamed"
	if _, err := h.app.SaveAccount(AccountInput{Account: v.Account}); err != nil {
		t.Fatal(err)
	}
	if got, _ := h.secrets.Get("github:" + v.Account.ID); got != appToken {
		t.Fatal("editing dropped the token")
	}
	if _, err := h.app.SaveAccount(AccountInput{Account: accounts.Account{Provider: accounts.GitHub}}); err == nil {
		t.Fatal("a new account without a token was accepted")
	}
	if _, err := h.app.SaveAccount(AccountInput{Account: accounts.Account{Provider: accounts.GitHub}, Token: "a b"}); err == nil {
		t.Fatal("a token with a space was accepted")
	}

	if err := h.app.DeleteAccount(v.Account.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.secrets.Get("github:" + v.Account.ID); err == nil {
		t.Fatal("DeleteAccount left the token in the secret store")
	}
}

func TestEditingBaseURLRequiresNewToken(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	key := "github:" + v.Account.ID

	// A second API server stands for the host the user typed by mistake.
	var hits int
	var mu sync.Mutex
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		if strings.Contains(r.Header.Get("Authorization"), appToken) {
			t.Errorf("the old token was sent to the new host")
		}
		fmt.Fprint(w, `[]`)
	}))
	defer other.Close()

	moved := v.Account
	moved.BaseURL = other.URL
	if _, err := h.app.SaveAccount(AccountInput{Account: moved}); !errors.Is(err, accounts.ErrTokenRequired) {
		t.Fatalf("err = %v, want ErrTokenRequired", err)
	}
	// Nothing changed: the account still points at the old host with its token.
	got, _ := h.r.Accounts.Get(v.Account.ID)
	if got.BaseURL != h.ts.URL {
		t.Fatalf("base URL changed to %q without a new token", got.BaseURL)
	}
	if tok, _ := h.secrets.Get(key); tok != appToken {
		t.Fatal("the rejected edit dropped the token")
	}
	// Account key detection after the rejected edit still goes only to the old host.
	if ls, _ := h.app.AccountKeys(); len(ls) != 1 || ls[0].Error != "" {
		t.Fatalf("AccountKeys = %+v", ls)
	}

	// With a new token, the edit goes through and the old token is gone.
	const newToken = "ghp_FOR_THE_NEW_HOST_99"
	if _, err := h.app.SaveAccount(AccountInput{Account: moved, Token: newToken}); err != nil {
		t.Fatal(err)
	}
	if tok, _ := h.secrets.Get(key); tok != newToken {
		t.Fatalf("secret store holds %q, want the new token", tok)
	}
	h.app.AccountKeys()
	mu.Lock()
	n := hits
	mu.Unlock()
	if n == 0 {
		t.Fatal("the new host was not used after the edit")
	}

	// Renaming or changing the SSH host keeps the token.
	renamed := moved
	renamed.BaseURL = other.URL
	renamed.Name, renamed.SSHHost = "Renamed", "ssh.example.com:2222"
	if _, err := h.app.SaveAccount(AccountInput{Account: renamed}); err != nil {
		t.Fatalf("rename without a token: %v", err)
	}
	if tok, _ := h.secrets.Get(key); tok != newToken {
		t.Fatal("renaming dropped the token")
	}

	// The provider cannot change, and a refused change keeps the token.
	switched := renamed
	switched.Provider = accounts.GitLab
	if _, err := h.app.SaveAccount(AccountInput{Account: switched, Token: "glpat-x"}); err == nil {
		t.Fatal("the provider changed")
	}
	if tok, _ := h.secrets.Get(key); tok != newToken {
		t.Fatal("a refused provider change dropped the token")
	}
}

func TestDemoEditingBaseURLRequiresNewToken(t *testing.T) {
	d := newDemoBackend(func(string, any) {}, NewBroker(nil, nil), false)
	views, _ := d.listAccounts()
	acc := views[0].Account
	acc.BaseURL = "https://ghe.example.com"
	if _, err := d.saveAccount(AccountInput{Account: acc}); !errors.Is(err, accounts.ErrTokenRequired) {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckAccountAndKeyListErrorsHideToken(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	if c, err := h.app.CheckAccount(v.Account.ID); err != nil || c.Login != "octocat" {
		t.Fatalf("CheckAccount = %+v, %v", c, err)
	}
	ls, err := h.app.AccountKeys()
	if err != nil || len(ls) != 1 || ls[0].Error != "" || len(ls[0].Keys) != 1 || ls[0].Keys[0].Fingerprint != h.oldFP {
		t.Fatalf("AccountKeys = %+v, %v", ls, err)
	}

	h.api.mu.Lock()
	h.api.failAll = true // every reply now quotes the Authorization header
	h.api.mu.Unlock()
	_, cerr := h.app.CheckAccount(v.Account.ID)
	if cerr == nil {
		t.Fatal("CheckAccount succeeded against a failing API")
	}
	ls, _ = h.app.AccountKeys()
	if ls[0].Error == "" {
		t.Fatal("AccountKeys reported no error")
	}
	h.assertNoToken(cerr, ls)
	if !strings.Contains(cerr.Error(), "[redacted]") {
		t.Fatalf("expected a redacted echo: %v", cerr)
	}
}

func TestReplaceOnAccountAddsVerifiesThenDeletes(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	rec, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != gitprov.ReplaceDone || !rec.Verified {
		t.Fatalf("result = %+v", rec)
	}
	if got := h.log.String(); got != "list add verify delete:1" {
		t.Fatalf("operations = %q", got)
	}
	if h.ver.got != h.newFP {
		t.Fatalf("verified with %s, want the new key %s", h.ver.got, h.newFP)
	}
	fps := h.api.fingerprints()
	if fps[h.oldFP] || !fps[h.newFP] {
		t.Fatalf("keys on the account: %v", fps)
	}
	job, err := h.r.Store.Load(h.jobID)
	if err != nil {
		t.Fatal(err)
	}
	if len(job.GitReplacements) != 1 || job.GitReplacements[0].State != gitprov.ReplaceDone || job.GitReplacements[0].AccountID != v.Account.ID {
		t.Fatalf("job records %+v", job.GitReplacements)
	}
	if len(h.events) < 4 {
		t.Fatalf("only %d job events", len(h.events))
	}
	h.assertNoToken(rec, job)
}

func TestReplaceOnAccountReloadsStaleCachedKey(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	// Before the rotation, the live path held the old key, and the keyring
	// may still cache it.
	job, _ := h.r.Store.Load(h.jobID)
	stale, _, _, err := keys.Generate(keys.KeyEd25519, 0, "stale", nil)
	if err != nil {
		t.Fatal(err)
	}
	staleSigner, err := ssh.ParsePrivateKey(stale)
	if err != nil {
		t.Fatal(err)
	}
	h.r.Keyring.Put(job.LiveKeyPath(), staleSigner)
	rec, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err != nil || rec.State != gitprov.ReplaceDone {
		t.Fatalf("result = %+v, %v", rec, err)
	}
	if h.ver.got != h.newFP {
		t.Fatalf("verified with %s, want %s", h.ver.got, h.newFP)
	}
}

func TestReplaceOnAccountVerifyFailureIsPartial(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	h.ver.fail = true
	rec, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != gitprov.ReplacePartial || rec.Verified || rec.Error == "" {
		t.Fatalf("result = %+v", rec)
	}
	if got := h.log.String(); got != "list add verify" {
		t.Fatalf("operations = %q (no delete after a failed verification)", got)
	}
	fps := h.api.fingerprints()
	if !fps[h.oldFP] || !fps[h.newFP] {
		t.Fatalf("both keys must stay: %v", fps)
	}
	job, _ := h.r.Store.Load(h.jobID)
	if r, ok := job.GitReplacement(v.Account.ID); !ok || r.State != gitprov.ReplacePartial || r.NewKeyID == "" {
		t.Fatalf("job record = %+v, %v", r, ok)
	}
	h.assertNoToken(rec, job)

	// A retry after the problem is fixed reuses the added key.
	h.ver.fail = false
	rec, err = h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err != nil || rec.State != gitprov.ReplaceDone {
		t.Fatalf("retry = %+v, %v", rec, err)
	}
	if got := h.log.String(); got != "list add verify list verify delete:1" {
		t.Fatalf("operations = %q", got)
	}
}

func TestReplaceOnAccountProviderErrorsHideToken(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	h.api.mu.Lock()
	h.api.failAll = true
	h.api.mu.Unlock()
	rec, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != gitprov.ReplaceFailed {
		t.Fatalf("result = %+v", rec)
	}
	job, _ := h.r.Store.Load(h.jobID)
	h.assertNoToken(rec, job)
}

func TestReplaceOnAccountRefusesUnfinishedRotation(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	job, _ := h.r.Store.Load(h.jobID)
	job.State, job.Finalize = rotation.JobAwaitingFinalize, nil
	if err := h.r.Store.Save(job); err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID); err == nil {
		t.Fatal("replaced the key of an unfinished rotation")
	}
	if got := h.log.String(); got != "" {
		t.Fatalf("the provider was contacted: %q", got)
	}
}

func TestReplaceOnAccountWithoutTokenAsksForIt(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	h.r.Secrets = secrets.NewManager(&secrets.Memory{}) // a new session without a secret store entry
	_, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("err = %v", err)
	}
	if got := h.log.String(); got != "" {
		t.Fatalf("the provider was contacted: %q", got)
	}
	list, _ := h.app.ListAccounts()
	if list[0].Token != secrets.LocationNone {
		t.Fatalf("token status = %q", list[0].Token)
	}
}

func TestDemoAccountsReplaceAndPartial(t *testing.T) {
	d := newDemoBackend(func(string, any) {}, NewBroker(nil, nil), false)
	ctx := context.Background()
	views, _ := d.listAccounts()
	// The first three demo accounts are Git hosting accounts; the cloud
	// accounts follow.
	if len(views) < 3 || views[2].Token != secrets.LocationNone || views[2].Account.Provider.IsCloud() {
		t.Fatalf("demo accounts = %+v", views)
	}
	var hist *rotation.Job
	for _, j := range d.jobs {
		if j.State == rotation.JobFinalized {
			hist = j
		}
	}
	if hist == nil {
		t.Fatal("no finalised demo job")
	}
	rec, err := d.replaceOnAccount(ctx, hist.ID, views[0].Account.ID)
	if err != nil || rec.State != gitprov.ReplaceDone {
		t.Fatalf("GitHub demo replace = %+v, %v", rec, err)
	}
	if _, err := d.replaceOnAccount(ctx, hist.ID, views[2].Account.ID); err == nil {
		t.Fatal("Bitbucket without a token was accepted")
	}
}
