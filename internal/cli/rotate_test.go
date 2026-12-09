package cli

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
	"github.com/idsulik/rossh/internal/settings"
)

// These tests run "rossh rotate" with accounts on a core over temporary
// directories, an in-memory secret store, an httptest GitHub API and a fake
// SSH verifier. No host is in the inventory, so nothing is dialled.

const goodToken = "ghp_CLI_GOOD_TOKEN_123"

// fakeAPI serves /api/v3/user/keys for the token goodToken.
type fakeAPI struct {
	mu   sync.Mutex
	keys map[int][2]string // id → title, key
	next int
	ops  []string
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+goodToken {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"message":"Bad credentials"}`)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v3")
	switch {
	case r.Method == http.MethodGet && path == "/user/keys":
		f.ops = append(f.ops, "list")
		out := []map[string]any{}
		for id := 1; id <= f.next; id++ {
			if k, ok := f.keys[id]; ok {
				out = append(out, map[string]any{"id": id, "title": k[0], "key": k[1]})
			}
		}
		json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && path == "/user/keys":
		f.ops = append(f.ops, "add")
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		id := f.addLocked(body["title"], body["key"])
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]any{"id": id, "title": body["title"], "key": body["key"]})
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/user/keys/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "/user/keys/"))
		f.ops = append(f.ops, "delete")
		if _, ok := f.keys[id]; !ok {
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
			return
		}
		delete(f.keys, id)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	}
}

func (f *fakeAPI) addLocked(title, key string) int {
	f.next++
	if f.keys == nil {
		f.keys = map[int][2]string{}
	}
	f.keys[f.next] = [2]string{title, key}
	return f.next
}

func (f *fakeAPI) fingerprints() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for _, k := range f.keys {
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k[1])); err == nil {
			out[ssh.FingerprintSHA256(pub)] = true
		}
	}
	return out
}

func (f *fakeAPI) changed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, op := range f.ops {
		if op != "list" {
			return true
		}
	}
	return false
}

type fakeVerifier struct{ fail bool }

func (v *fakeVerifier) VerifyKey(_ context.Context, ep gitprov.Endpoint, _ ssh.Signer) error {
	if v.fail {
		return gitprov.Permanent(fmt.Errorf("ssh %s: permission denied", ep))
	}
	return nil
}

type cliHarness struct {
	t       *testing.T
	api     *fakeAPI
	ver     *fakeVerifier
	keyPath string
	oldFP   string
	core    *core.Core
}

func newCLIHarness(t *testing.T) *cliHarness {
	t.Helper()
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	dataDir := filepath.Join(dir, "data")
	for _, d := range []string{sshDir, dataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	priv, line, pub, err := keys.Generate(keys.KeyEd25519, 0, "me@laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", line, 0o600); err != nil {
		t.Fatal(err)
	}
	h := &cliHarness{t: t, api: &fakeAPI{}, ver: &fakeVerifier{}, keyPath: keyPath, oldFP: ssh.FingerprintSHA256(pub)}
	ts := httptest.NewTLSServer(http.HandlerFunc(h.api.serve))
	t.Cleanup(ts.Close)
	h.api.addLocked("Laptop", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))))

	h.core = &core.Core{
		SSHDir:      sshDir,
		Keyring:     keys.NewKeyring(nil),
		Verifier:    &hostkeys.Verifier{Files: []string{filepath.Join(sshDir, "known_hosts")}},
		Manual:      &inventory.ManualStore{Path: filepath.Join(dataDir, "hosts.json")},
		Notes:       &inventory.NoteStore{Path: filepath.Join(dataDir, "notes.json")},
		Store:       &rotation.Store{Dir: filepath.Join(dataDir, "jobs")},
		Settings:    &settings.Store{Path: filepath.Join(dataDir, "settings.json")},
		Accounts:    &accounts.Store{Path: filepath.Join(dataDir, "accounts.json")},
		Secrets:     secrets.NewManager(&secrets.Memory{}),
		CloudHosts:  &inventory.CloudStore{Path: filepath.Join(dataDir, "cloud-hosts.json")},
		Removals:    &accounts.RemovalLog{Path: filepath.Join(dataDir, "key-removals.json")},
		GitHTTP:     ts.Client(),
		GitVerifier: h.ver,
	}
	h.addAccount("Work", goodToken, ts.URL)
	h.addAccount("Broken", "ghp_REVOKED", ts.URL)
	orig := newCore
	newCore = func(*env) (*core.Core, error) { return h.core, nil }
	t.Cleanup(func() { newCore = orig })
	return h
}

func (h *cliHarness) addAccount(name, token, base string) {
	h.t.Helper()
	acc, err := h.core.Accounts.Save(accounts.Account{Provider: accounts.GitHub, Name: name, BaseURL: base}, time.Now())
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.core.Secrets.Set(acc.SecretKey(), token); err != nil {
		h.t.Fatal(err)
	}
}

func (h *cliHarness) run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func decodeJob(t *testing.T, stdout string) *rotation.Job {
	t.Helper()
	var doc struct {
		Job *rotation.Job `json:"job"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil || doc.Job == nil {
		t.Fatalf("stdout is not a job document (%v):\n%s", err, stdout)
	}
	return doc.Job
}

func TestRotateSelectsHolderAccountsByDefault(t *testing.T) {
	h := newCLIHarness(t)
	code, stdout, stderr := h.run("--yes", "--json", "rotate", "--key", h.keyPath)
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	job := decodeJob(t, stdout)
	if len(job.Hosts) != 0 || len(job.Accounts) != 1 || job.Accounts[0].Name != "Work" || job.Accounts[0].State != rotation.HostDone {
		t.Fatalf("job = %+v", job.Accounts)
	}
	if !strings.Contains(stderr, "Warning: Broken is not selected") || !strings.Contains(stderr, "Bad credentials") {
		t.Fatalf("stderr does not report the failed listing:\n%s", stderr)
	}
	if strings.Contains(stdout+stderr, goodToken) || strings.Contains(stdout+stderr, "ghp_REVOKED") {
		t.Fatal("a token was printed")
	}
	fps := h.api.fingerprints()
	if fps[h.oldFP] || !fps[job.NewFingerprint] {
		t.Fatalf("keys on the account = %v", fps)
	}
}

func TestRotateAccountsNoneSelectsNoAccount(t *testing.T) {
	h := newCLIHarness(t)
	code, _, stderr := h.run("--yes", "rotate", "--key", h.keyPath, "--accounts", "none")
	if code != ExitError || !strings.Contains(stderr, "neither a host") {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if h.api.changed() {
		t.Fatal("an account was changed")
	}
	if jobs, _ := h.core.Store.List(); len(jobs) != 0 {
		t.Fatalf("%d jobs created", len(jobs))
	}
}

func TestRotateAccountFailureExitsPartial(t *testing.T) {
	h := newCLIHarness(t)
	h.ver.fail = true
	code, stdout, stderr := h.run("--yes", "--json", "rotate", "--key", h.keyPath, "--accounts", "Work")
	if code != ExitPartial {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	job := decodeJob(t, stdout)
	if a := job.Accounts[0]; a.State != rotation.HostFailed {
		t.Fatalf("account = %+v", a)
	}
	if fps := h.api.fingerprints(); !fps[h.oldFP] || fps[job.NewFingerprint] {
		t.Fatalf("keys on the account = %v", fps)
	}
	if !strings.Contains(stderr, "Work (account): failed") {
		t.Fatalf("progress does not show the account:\n%s", stderr)
	}
}

func TestRotateDryRunListsAccounts(t *testing.T) {
	h := newCLIHarness(t)
	code, stdout, stderr := h.run("--json", "rotate", "--key", h.keyPath, "--dry-run")
	if code != ExitOK {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	var doc struct {
		Preview rotation.Preview `json:"preview"`
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil {
		t.Fatal(err)
	}
	byName := map[string]rotation.AccountPlan{}
	for _, a := range doc.Preview.Accounts {
		byName[a.Name] = a
	}
	if w := byName["Work"]; !w.Selected || !w.Selectable || len(w.Steps) != 3 {
		t.Fatalf("Work = %+v", w)
	}
	if b := byName["Broken"]; b.Selected || b.Status != rotation.AccountUnknown {
		t.Fatalf("Broken = %+v", b)
	}
	if h.api.changed() {
		t.Fatal("a dry run changed an account")
	}
	// The human form names the accounts too.
	code, stdout, _ = h.run("rotate", "--key", h.keyPath, "--dry-run")
	if code != ExitOK || !strings.Contains(stdout, "Account Work (GitHub): update") || !strings.Contains(stdout, "Account Broken (GitHub): not selectable") {
		t.Fatalf("exit %d, stdout:\n%s", code, stdout)
	}
}

func TestRotateUnknownAccountIsAnError(t *testing.T) {
	h := newCLIHarness(t)
	code, _, stderr := h.run("--yes", "rotate", "--key", h.keyPath, "--accounts", "Nope")
	if code != ExitError || !strings.Contains(stderr, `account "Nope" not found`) {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if h.api.changed() {
		t.Fatal("an account was changed")
	}
}
