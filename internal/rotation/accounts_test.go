package rotation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/cloud"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshclient"
)

// These tests run account targets against in-memory providers: nothing
// leaves the process.

// fakeGitAcct is an in-memory Git hosting account.
type fakeGitAcct struct {
	mu   sync.Mutex
	keys []gitprov.Key
	next int
	ops  []string
	ep   gitprov.Endpoint
	// failAdd makes AddKey fail without adding; landThenFail makes it add
	// the key and still return the error (a lost answer).
	failAdd      error
	landThenFail error
	failDelete   map[string]error
	listErr      error
	// onAdd and onDelete run after a key was added or deleted, and
	// onDeleteAttempt before a delete is tried, without the lock.
	onAdd           func(title string)
	onDelete        func(id string)
	onDeleteAttempt func()
}

func newFakeGitAcct() *fakeGitAcct {
	return &fakeGitAcct{next: 100, ep: gitprov.Endpoint{Host: "github.com", User: "git"}, failDelete: map[string]error{}}
}

func normalized(line string) (string, string) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return strings.TrimSpace(line), ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
}

func (f *fakeGitAcct) put(title, line string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	pk, fp := normalized(line)
	id := strconv.Itoa(f.next)
	f.keys = append(f.keys, gitprov.Key{ID: id, Title: title, PublicKey: pk, Fingerprint: fp})
	return id
}

func (f *fakeGitAcct) log(op string) {
	f.mu.Lock()
	f.ops = append(f.ops, op)
	f.mu.Unlock()
}

func (f *fakeGitAcct) opsString() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.ops, " ")
}

func (f *fakeGitAcct) count(op string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, o := range f.ops {
		if o == op || strings.HasPrefix(o, op+":") {
			n++
		}
	}
	return n
}

func (f *fakeGitAcct) fps() map[string]int {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]int{}
	for _, k := range f.keys {
		out[k.Fingerprint]++
	}
	return out
}

func (f *fakeGitAcct) byFP(fp string) (gitprov.Key, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.keys {
		if k.Fingerprint == fp {
			return k, true
		}
	}
	return gitprov.Key{}, false
}

func (f *fakeGitAcct) Identity(context.Context) (string, error) { return "me", nil }
func (f *fakeGitAcct) SSHEndpoint() gitprov.Endpoint            { return f.ep }

func (f *fakeGitAcct) ListKeys(ctx context.Context) ([]gitprov.Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.log("list")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listErr != nil {
		return nil, f.listErr
	}
	return slices.Clone(f.keys), nil
}

func (f *fakeGitAcct) AddKey(ctx context.Context, title, publicKey string) (gitprov.Key, error) {
	if err := ctx.Err(); err != nil {
		return gitprov.Key{}, err
	}
	f.log("add:" + title)
	f.mu.Lock()
	if err := f.failAdd; err != nil {
		f.mu.Unlock()
		return gitprov.Key{}, err
	}
	land := f.landThenFail
	f.mu.Unlock()
	id := f.put(title, publicKey)
	if f.onAdd != nil {
		f.onAdd(title)
	}
	if land != nil {
		return gitprov.Key{}, land
	}
	k, _ := f.byID(id)
	return k, nil
}

func (f *fakeGitAcct) byID(id string) (gitprov.Key, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, k := range f.keys {
		if k.ID == id {
			return k, true
		}
	}
	return gitprov.Key{}, false
}

func (f *fakeGitAcct) DeleteKey(ctx context.Context, id string) error {
	f.mu.Lock()
	hook := f.onDeleteAttempt
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f.log("delete:" + id)
	f.mu.Lock()
	if err := f.failDelete[id]; err != nil {
		f.mu.Unlock()
		return err
	}
	n := len(f.keys)
	f.keys = slices.DeleteFunc(f.keys, func(k gitprov.Key) bool { return k.ID == id })
	gone := len(f.keys) == n
	f.mu.Unlock()
	if gone {
		return &gitprov.APIError{Provider: accounts.GitHub, Status: http.StatusNotFound, Message: "Not Found"}
	}
	if f.onDelete != nil {
		f.onDelete(id)
	}
	return nil
}

// fakeGitVerifier records the keys it was asked to verify.
type fakeGitVerifier struct {
	mu       sync.Mutex
	fps      []string
	fail     error
	onVerify func()
}

func (v *fakeGitVerifier) VerifyKey(ctx context.Context, ep gitprov.Endpoint, s ssh.Signer) error {
	v.mu.Lock()
	v.fps = append(v.fps, ssh.FingerprintSHA256(s.PublicKey()))
	fail, hook := v.fail, v.onVerify
	v.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail != nil {
		return gitprov.Permanent(fail)
	}
	return nil
}

func (v *fakeGitVerifier) setFail(err error) {
	v.mu.Lock()
	v.fail = err
	v.mu.Unlock()
}

// fakeCloudAcct is an in-memory cloud account key list.
type fakeCloudAcct struct {
	mu       sync.Mutex
	provider accounts.Provider
	keys     []cloud.Key
	next     int
	ops      []string
	// failImport counts the imports that fail, per region.
	failImport map[string]int
	// unchecked are regions whose key pairs cannot be listed.
	unchecked map[string]string
}

func newFakeCloudAcct(p accounts.Provider) *fakeCloudAcct {
	return &fakeCloudAcct{provider: p, next: 500, failImport: map[string]int{}, unchecked: map[string]string{}}
}

func (f *fakeCloudAcct) put(region, name, line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	pk, fp := normalized(line)
	f.keys = append(f.keys, cloud.Key{ID: fmt.Sprintf("key-%d", f.next), Name: name, Region: region, PublicKey: pk, Fingerprint: fp})
}

func (f *fakeCloudAcct) snapshot() []cloud.Key {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.keys)
}

func (f *fakeCloudAcct) Check(context.Context) (string, error)       { return "ok", nil }
func (f *fakeCloudAcct) ListVMs(context.Context) ([]cloud.VM, error) { return nil, nil }

func (f *fakeCloudAcct) ListKeys(ctx context.Context) ([]cloud.Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "list")
	var out []cloud.Key
	for _, k := range f.keys {
		if _, bad := f.unchecked[k.Region]; !bad {
			out = append(out, k)
		}
	}
	if len(f.unchecked) > 0 {
		return out, &cloud.RegionError{Failed: f.unchecked}
	}
	return out, nil
}

func (f *fakeCloudAcct) ImportKey(ctx context.Context, region, name, publicKey string) (cloud.Key, error) {
	if err := ctx.Err(); err != nil {
		return cloud.Key{}, err
	}
	f.mu.Lock()
	f.ops = append(f.ops, "import:"+region+":"+name)
	if f.failImport[region] > 0 {
		f.failImport[region]--
		f.mu.Unlock()
		return cloud.Key{}, errors.New("RequestLimitExceeded")
	}
	pk, fp := normalized(publicKey)
	for _, k := range f.keys {
		if f.provider != accounts.DigitalOcean && k.Region == region && k.Name == name {
			f.mu.Unlock()
			return cloud.Key{}, &cloud.APIError{Provider: f.provider, Status: http.StatusConflict, Message: "name taken"}
		}
		if f.provider != accounts.AWS && k.Fingerprint == fp {
			f.mu.Unlock()
			return cloud.Key{}, &cloud.APIError{Provider: f.provider, Status: http.StatusUnprocessableEntity, Message: "key already in use"}
		}
	}
	f.next++
	k := cloud.Key{ID: fmt.Sprintf("key-%d", f.next), Name: name, Region: region, PublicKey: pk, Fingerprint: fp}
	f.keys = append(f.keys, k)
	f.mu.Unlock()
	return k, nil
}

func (f *fakeCloudAcct) DeleteKey(ctx context.Context, k cloud.Key) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "delete:"+k.Region+":"+k.Name)
	n := len(f.keys)
	f.keys = slices.DeleteFunc(f.keys, func(x cloud.Key) bool { return x.ID == k.ID && x.Region == k.Region })
	if len(f.keys) == n {
		return &cloud.APIError{Provider: f.provider, Status: http.StatusNotFound}
	}
	return nil
}

// fakeAccounts is an AccountBackend over fake accounts.
type fakeAccounts struct {
	mu      sync.Mutex
	accs    []accounts.Account
	git     map[string]*fakeGitAcct
	cloud   map[string]*fakeCloudAcct
	ver     *fakeGitVerifier
	openErr map[string]error
	redact  func(string) string
}

func newFakeAccounts() *fakeAccounts {
	return &fakeAccounts{git: map[string]*fakeGitAcct{}, cloud: map[string]*fakeCloudAcct{}, ver: &fakeGitVerifier{}, openErr: map[string]error{}}
}

func (b *fakeAccounts) addGit(id, name string) *fakeGitAcct {
	g := newFakeGitAcct()
	b.accs = append(b.accs, accounts.Account{ID: id, Provider: accounts.GitHub, Name: name})
	b.git[id] = g
	return g
}

func (b *fakeAccounts) addCloud(id, name string, p accounts.Provider) *fakeCloudAcct {
	c := newFakeCloudAcct(p)
	b.accs = append(b.accs, accounts.Account{ID: id, Provider: p, Name: name})
	b.cloud[id] = c
	return c
}

func (b *fakeAccounts) List() ([]accounts.Account, error) { return slices.Clone(b.accs), nil }

func (b *fakeAccounts) Open(_ context.Context, id string) (*AccountClient, error) {
	b.mu.Lock()
	err := b.openErr[id]
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(b.accs, func(a accounts.Account) bool { return a.ID == id })
	if i < 0 {
		return nil, fmt.Errorf("%w: %s", accounts.ErrNotFound, id)
	}
	c := &AccountClient{Account: b.accs[i], Redact: b.redact}
	if g := b.git[id]; g != nil {
		c.Git, c.Verifier = g, b.ver
	} else {
		c.Cloud = b.cloud[id]
	}
	return c, nil
}

// accountEngine is the harness engine with the fake accounts.
func (h *harness) accountEngine(b *fakeAccounts) *Engine {
	e := h.engine()
	e.Accounts = b
	e.AccountVerifyDelays = []time.Duration{}
	return e
}

// pubLine is the public key line of pub, without a comment.
func pubLine(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func accountJob(t *testing.T, j *Job, id string) AccountJob {
	t.Helper()
	i := j.AccountIndex(id)
	if i < 0 {
		t.Fatalf("job has no account %s", id)
	}
	return j.Accounts[i]
}

func TestAccountGitHappyPathWithHosts(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	oldID := gh.put("Laptop", pubLine(h.oldPub))
	gh.put("Desk", h.other1)

	e := h.accountEngine(b)
	var states []string
	e.OnEvent = func(ev Event) {
		h.onEvent(ev)
		if i := ev.Job.AccountIndex("acc-gh"); i >= 0 {
			s := string(ev.Job.Accounts[i].State)
			if len(states) == 0 || states[len(states)-1] != s {
				states = append(states, s)
			}
		}
	}
	gh.onAdd = func(title string) {
		// Hosts run first, and the title was saved before the write.
		jobs, _ := h.store.List()
		if len(jobs) != 1 {
			t.Errorf("jobs = %d", len(jobs))
			return
		}
		for _, hj := range jobs[0].Hosts {
			if hj.State != HostDone {
				t.Errorf("host %s is %s when the account is changed", hj.HostID, hj.State)
			}
		}
		if a := accountJob(t, jobs[0], "acc-gh"); a.NewTitle != title {
			t.Errorf("saved title %q, adding %q", a.NewTitle, title)
		}
	}

	req := h.request()
	req.AccountIDs = []string{"acc-gh", "acc-gh"}
	job, err := e.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if job.State != JobAwaitingFinalize || len(job.Accounts) != 1 {
		t.Fatalf("job %s with %d accounts", job.State, len(job.Accounts))
	}
	a := accountJob(t, job, "acc-gh")
	if a.State != HostDone || a.Error != "" || !a.Verified || a.Kind != AccountGit || a.Name != "Work GitHub" || a.Endpoint != "git@github.com" {
		t.Fatalf("account = %+v", a)
	}
	if a.NewTitle != "Laptop (rossh 2026-12-08)" || a.NewKeyID == "" || !slices.Equal(a.RemovedKeyIDs, []string{oldID}) {
		t.Fatalf("account = %+v", a)
	}
	if len(a.OldKeys) != 1 || a.OldKeys[0].ID != oldID || a.OldPublicKey != pubLine(h.oldPub) {
		t.Fatalf("old key record = %+v", a)
	}
	if got := strings.Join(states, " "); got != "pending new_added verified done" {
		t.Fatalf("account states = %s", got)
	}
	fps := gh.fps()
	if fps[h.oldFP()] != 0 || fps[job.NewFingerprint] != 1 || len(fps) != 2 {
		t.Fatalf("keys on the account = %v", fps)
	}
	if !slices.Equal(b.ver.fps, []string{job.NewFingerprint}) {
		t.Fatalf("verified with %v, want only the new key", b.ver.fps)
	}
	for _, hj := range job.Hosts {
		if hj.State != HostDone {
			t.Fatalf("host %s = %s", hj.HostID, hj.State)
		}
	}
	// The account record reached the disk.
	if got := accountJob(t, h.loadJob(job.ID), "acc-gh"); got.State != HostDone {
		t.Fatalf("stored account = %+v", got)
	}
	// Finish needs nothing more.
	if err := e.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
}

func TestAccountGitVerifyFailureRemovesNewKeyThenRetry(t *testing.T) {
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	gh.put("Laptop", pubLine(h.oldPub))
	b.ver.setFail(errors.New("permission denied (publickey)"))

	e := h.accountEngine(b)
	req := h.request()
	req.AccountIDs = []string{"acc-gh"}
	job, err := e.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	a := accountJob(t, job, "acc-gh")
	if a.State != HostFailed || !strings.Contains(a.Error, "removed again") || !strings.Contains(a.Error, "permission denied") {
		t.Fatalf("account = %+v", a)
	}
	if fps := gh.fps(); fps[h.oldFP()] != 1 || fps[job.NewFingerprint] != 0 {
		t.Fatalf("keys on the account = %v", fps)
	}
	if gh.count("delete") != 1 {
		t.Fatalf("operations = %s", gh.opsString())
	}

	b.ver.setFail(nil)
	if err := h.accountEngine(b).RetryAccounts(context.Background(), job.ID, []string{"acc-gh"}); err != nil {
		t.Fatal(err)
	}
	job = h.loadJob(job.ID)
	if a := accountJob(t, job, "acc-gh"); a.State != HostDone || a.Error != "" {
		t.Fatalf("after retry: %+v", a)
	}
	if fps := gh.fps(); fps[h.oldFP()] != 0 || fps[job.NewFingerprint] != 1 {
		t.Fatalf("keys on the account = %v", fps)
	}
	if job.State != JobAwaitingFinalize {
		t.Fatalf("job = %s", job.State)
	}
}

func TestAccountGitOldDeleteFailureIsPartialThenRetry(t *testing.T) {
	h := newHarness(t)
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	oldID := gh.put("Laptop", pubLine(h.oldPub))
	gh.failDelete[oldID] = &gitprov.APIError{Provider: accounts.GitHub, Status: http.StatusInternalServerError, Message: "boom"}

	e := h.accountEngine(b)
	job, err := e.Start(context.Background(), StartRequest{KeyPath: h.keyPath, AccountIDs: []string{"acc-gh"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(job.Hosts) != 0 {
		t.Fatalf("hosts = %v", job.Hosts)
	}
	a := accountJob(t, job, "acc-gh")
	if a.State != HostPartial || !a.Verified || !strings.Contains(a.Error, "old key was kept") {
		t.Fatalf("account = %+v", a)
	}
	if fps := gh.fps(); fps[h.oldFP()] != 1 || fps[job.NewFingerprint] != 1 {
		t.Fatalf("keys on the account = %v", fps)
	}
	adds := gh.count("add")

	gh.mu.Lock()
	delete(gh.failDelete, oldID)
	gh.mu.Unlock()
	if err := h.accountEngine(b).RetryTargets(context.Background(), job.ID, nil, []string{"acc-gh"}); err != nil {
		t.Fatal(err)
	}
	a = accountJob(t, h.loadJob(job.ID), "acc-gh")
	if a.State != HostDone || !slices.Equal(a.RemovedKeyIDs, []string{oldID}) {
		t.Fatalf("after retry: %+v", a)
	}
	if gh.count("add") != adds {
		t.Fatalf("the retry added the key again: %s", gh.opsString())
	}
	// A done account is skipped by another retry; an unknown one refused.
	if err := h.accountEngine(b).RetryAccounts(context.Background(), job.ID, []string{"nope"}); err == nil || !strings.Contains(err.Error(), "not part of job") {
		t.Fatalf("unknown account: %v", err)
	}
}

// TestAccountResumeAfterInterruptionIsIdempotent runs a rotation of an
// account (and host a) that arm cancels at one point, then resumes it with
// a fresh engine and checks that the account ends done with exactly one new
// key and one add.
func TestAccountResumeAfterInterruptionIsIdempotent(t *testing.T) {
	cases := []struct {
		name  string
		state HostState
		arm   func(cancel context.CancelFunc, gh *fakeGitAcct, b *fakeAccounts, h *harness)
	}{
		{"before accounts start", HostPending, func(cancel context.CancelFunc, gh *fakeGitAcct, b *fakeAccounts, h *harness) {
			h.net.onConnect = func(string, sshclient.AuthMode) error { cancel(); return nil }
		}},
		{"add answer lost", HostPending, func(cancel context.CancelFunc, gh *fakeGitAcct, b *fakeAccounts, h *harness) {
			gh.landThenFail = context.Canceled
			gh.onAdd = func(string) { cancel() }
		}},
		{"after add", HostNewAdded, func(cancel context.CancelFunc, gh *fakeGitAcct, b *fakeAccounts, h *harness) {
			gh.onAdd = func(string) { cancel() }
		}},
		{"after verify", HostVerified, func(cancel context.CancelFunc, gh *fakeGitAcct, b *fakeAccounts, h *harness) {
			b.ver.onVerify = cancel
		}},
		{"during old key removal", HostVerified, func(cancel context.CancelFunc, gh *fakeGitAcct, b *fakeAccounts, h *harness) {
			gh.onDeleteAttempt = cancel
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, "config:a")
			b := newFakeAccounts()
			gh := b.addGit("acc-gh", "Work GitHub")
			gh.put("Laptop", pubLine(h.oldPub))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c.arm(cancel, gh, b, h)

			req := h.request()
			req.AccountIDs = []string{"acc-gh"}
			job, err := h.accountEngine(b).Start(ctx, req)
			if !errors.Is(err, context.Canceled) || job == nil {
				t.Fatalf("start: %v", err)
			}
			stored := h.loadJob(job.ID)
			a := accountJob(t, stored, "acc-gh")
			if stored.State != JobRunning || a.State != c.state {
				t.Fatalf("after the interruption: job %s, account %s (%s)", stored.State, a.State, a.Error)
			}
			if c.state == HostPending && c.name == "before accounts start" && gh.count("add") != 0 {
				t.Fatalf("the account was touched after a cancellation: %s", gh.opsString())
			}

			// Resume with a fresh engine and nothing armed.
			h.net.onConnect = nil
			gh.mu.Lock()
			gh.onAdd, gh.landThenFail, gh.onDeleteAttempt = nil, nil, nil
			clear(gh.failDelete)
			gh.mu.Unlock()
			b.ver.onVerify = nil
			if err := h.accountEngine(b).Resume(context.Background(), job.ID); err != nil {
				t.Fatal(err)
			}
			done := h.loadJob(job.ID)
			if a := accountJob(t, done, "acc-gh"); a.State != HostDone || a.Error != "" {
				t.Fatalf("after resume: %+v", a)
			}
			if done.State != JobAwaitingFinalize || hostJob(t, done, "config:a").State != HostDone {
				t.Fatalf("job %s, host %s", done.State, hostJob(t, done, "config:a").State)
			}
			if fps := gh.fps(); fps[h.oldFP()] != 0 || fps[done.NewFingerprint] != 1 {
				t.Fatalf("keys on the account = %v", fps)
			}
			if n := gh.count("add"); n != 1 {
				t.Fatalf("the new key was added %d times: %s", n, gh.opsString())
			}
		})
	}
}

func TestFinalizeBlockedByUnfinishedAccountUnlessForced(t *testing.T) {
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	gh.put("Laptop", pubLine(h.oldPub))
	b.ver.setFail(errors.New("permission denied (publickey)"))
	e := h.accountEngine(b)
	req := h.request()
	req.AccountIDs = []string{"acc-gh"}
	job, err := e.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	err = e.Finalize(context.Background(), job.ID, false)
	if !errors.Is(err, ErrNotAllHostsDone) || !strings.Contains(err.Error(), "Work GitHub (account)") || !strings.Contains(err.Error(), "hosts or accounts") {
		t.Fatalf("finalize: %v", err)
	}
	if j := h.loadJob(job.ID); j.Finalize != nil || j.State != JobAwaitingFinalize {
		t.Fatalf("refused finalisation changed the job: %s %+v", j.State, j.Finalize)
	}
	if err := e.Finalize(context.Background(), job.ID, true); err != nil {
		t.Fatal(err)
	}
	rec := h.loadJob(job.ID).Finalize
	if !rec.Forced || !slices.Equal(rec.ForcedAccounts, []string{"acc-gh"}) || len(rec.ForcedHosts) != 0 {
		t.Fatalf("finalize record = %+v", rec)
	}
	// The archived old key cannot be deleted while the account may hold
	// only the old key.
	if err := e.DeleteArchivedKey(job.ID); err == nil || !strings.Contains(err.Error(), "Work GitHub") {
		t.Fatalf("delete archived key: %v", err)
	}
}

func TestRevertRestoresOldKeyOnAccountAndRemovesNewKey(t *testing.T) {
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	gh.put("Laptop", pubLine(h.oldPub))
	e := h.accountEngine(b)
	req := h.request()
	req.AccountIDs = []string{"acc-gh"}
	job, err := e.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if accountJob(t, job, "acc-gh").State != HostDone {
		t.Fatalf("account = %+v", accountJob(t, job, "acc-gh"))
	}
	// The staged new key is in ~/.ssh: only the rotation's own revert may
	// remove it from the account.
	if _, err := os.Stat(job.StagedPath); err != nil {
		t.Fatal(err)
	}
	if err := h.accountEngine(b).RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	a := accountJob(t, j, "acc-gh")
	if j.State != JobReverted || a.State != HostRolledBack || a.KeptNewKey || a.Error != "" {
		t.Fatalf("job %s, account %+v", j.State, a)
	}
	fps := gh.fps()
	if fps[h.oldFP()] != 1 || fps[job.NewFingerprint] != 0 {
		t.Fatalf("keys on the account = %v", fps)
	}
	if k, _ := gh.byFP(h.oldFP()); k.Title != "Laptop" {
		t.Fatalf("old key added back as %q", k.Title)
	}
}

func TestRollbackAccountAfterFinalizeKeepsNewKeyAndRevertRemovesIt(t *testing.T) {
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	gh.put("Laptop", pubLine(h.oldPub))
	e := h.accountEngine(b)
	req := h.request()
	req.AccountIDs = []string{"acc-gh"}
	job, err := e.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := h.accountEngine(b).RollbackAccount(context.Background(), job.ID, "acc-gh"); err != nil {
		t.Fatal(err)
	}
	a := accountJob(t, h.loadJob(job.ID), "acc-gh")
	if a.State != HostRolledBack || !a.KeptNewKey {
		t.Fatalf("account = %+v", a)
	}
	if fps := gh.fps(); fps[h.oldFP()] != 1 || fps[job.NewFingerprint] != 1 {
		t.Fatalf("keys on the account = %v", fps)
	}
	if err := h.accountEngine(b).RollbackAccount(context.Background(), job.ID, "acc-gh"); err == nil {
		t.Fatal("a second rollback was not refused")
	}
	// Reverting the whole rotation removes the new key too: the live key
	// is the new key now.
	if err := h.accountEngine(b).RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	if fps := gh.fps(); fps[h.oldFP()] != 1 || fps[job.NewFingerprint] != 0 {
		t.Fatalf("keys on the account after revert = %v", fps)
	}
	if a := accountJob(t, h.loadJob(job.ID), "acc-gh"); a.State != HostRolledBack || a.KeptNewKey {
		t.Fatalf("account after revert = %+v", a)
	}
}

func TestLiveKeyExceptionIsNarrow(t *testing.T) {
	h := newHarness(t)
	b := newFakeAccounts()
	gh := b.addGit("acc-gh", "Work GitHub")
	gh.put("Laptop", pubLine(h.oldPub))
	h.writeOtherKey("id_other")
	otherPub, err := os.ReadFile(h.sshDir + "/id_other.pub")
	if err != nil {
		t.Fatal(err)
	}
	otherID := gh.put("Other", string(otherPub))
	_, otherFP := normalized(string(otherPub))

	e := h.accountEngine(b)
	job, err := e.Start(context.Background(), StartRequest{KeyPath: h.keyPath, AccountIDs: []string{"acc-gh"}})
	if err != nil {
		t.Fatal(err)
	}
	newKey, ok := gh.byFP(job.NewFingerprint)
	if !ok {
		t.Fatal("the new key is not on the account")
	}
	ctx := context.Background()
	// Without an exception, the staged new key is refused, as in Settings.
	rem, err := gitprov.RemoveKey(ctx, gh, gitprov.RemoveRequest{KeyID: newKey.ID, Fingerprint: job.NewFingerprint, Live: e.liveKey})
	if !gitprov.IsRefused(err) || !strings.Contains(rem.Error, StagedSuffix) {
		t.Fatalf("staged key without exception: %+v, %v", rem, err)
	}
	// The exception names one key: another local key is still refused.
	for _, req := range []gitprov.RemoveRequest{
		{KeyID: otherID, Fingerprint: otherFP, Live: e.liveKey, OwnNewKey: job.NewFingerprint},
		{KeyID: otherID, Fingerprint: otherFP, Live: e.liveKey, ReplacedKey: h.oldFP()},
	} {
		if _, err := gitprov.RemoveKey(ctx, gh, req); !gitprov.IsRefused(err) {
			t.Fatalf("another local key was not refused: %v", err)
		}
	}
	if _, ok := gh.byFP(job.NewFingerprint); !ok || gh.fps()[otherFP] != 1 {
		t.Fatalf("a key was deleted: %v", gh.fps())
	}
	if err := h.accountEngine(b).RollbackAccount(ctx, job.ID, "acc-gh"); err != nil {
		t.Fatal(err)
	}
	if fps := gh.fps(); fps[job.NewFingerprint] != 0 || fps[h.oldFP()] != 1 || fps[otherFP] != 1 {
		t.Fatalf("keys after rollback = %v", fps)
	}
}

func TestStartRefusesAccountsThatCannotBeTargets(t *testing.T) {
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	holder := b.addGit("acc-ok", "Holder")
	holder.put("Laptop", pubLine(h.oldPub))
	b.addGit("acc-no", "Elsewhere").put("Desk", h.other1)
	broken := b.addGit("acc-err", "Broken")
	broken.listErr = errors.New("GitHub answered 503")
	b.openErr["acc-tok"] = errors.New("no token is stored for Tokenless; enter it in Settings › Accounts")
	b.accs = append(b.accs, accounts.Account{ID: "acc-tok", Provider: accounts.GitHub, Name: "Tokenless"})

	for id, want := range map[string]string{
		"acc-no":  "Elsewhere cannot be updated, because it does not hold the old key",
		"acc-err": "Broken cannot be updated, because its keys could not be listed: GitHub answered 503",
		"acc-tok": "no token is stored for Tokenless",
		"acc-xx":  "acc-xx",
	} {
		req := h.request()
		req.AccountIDs = []string{"acc-ok", id}
		job, err := h.accountEngine(b).Start(context.Background(), req)
		if err == nil || job != nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v, want %q", id, err, want)
		}
	}
	if jobs, _ := h.store.List(); len(jobs) != 0 {
		t.Fatalf("a refused request created %d jobs", len(jobs))
	}
	if _, err := os.Stat(h.keyPath + StagedSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused request staged a key: %v", err)
	}
	if holder.count("add") != 0 {
		t.Fatalf("a refused request changed an account: %s", holder.opsString())
	}
	if _, err := h.accountEngine(b).Start(context.Background(), StartRequest{KeyPath: h.keyPath}); err == nil || !strings.Contains(err.Error(), "no hosts or accounts") {
		t.Fatalf("empty request: %v", err)
	}
	e := h.engine() // no account backend
	req := h.request()
	req.AccountIDs = []string{"acc-ok"}
	if _, err := e.Start(context.Background(), req); err == nil {
		t.Fatal("accounts without a backend were accepted")
	}
}

func TestAccountErrorsNeverHoldTheToken(t *testing.T) {
	const token = "ghp_SECRET_TOKEN_0123456789"
	h := newHarness(t)
	b := newFakeAccounts()
	b.redact = func(s string) string { return strings.ReplaceAll(s, token, "[redacted]") }
	gh := b.addGit("acc-gh", "Work GitHub")
	gh.put("Laptop", pubLine(h.oldPub))
	gh.failAdd = &gitprov.APIError{Provider: accounts.GitHub, Status: http.StatusUnprocessableEntity, Message: "bad request with " + token}
	var events []string
	e := h.accountEngine(b)
	e.OnEvent = func(ev Event) {
		data, _ := json.Marshal(ev.Job)
		events = append(events, string(data))
	}
	job, err := e.Start(context.Background(), StartRequest{KeyPath: h.keyPath, AccountIDs: []string{"acc-gh"}})
	if err != nil {
		t.Fatal(err)
	}
	a := accountJob(t, job, "acc-gh")
	if a.State != HostFailed || !strings.Contains(a.Error, "[redacted]") {
		t.Fatalf("account = %+v", a)
	}
	data, _ := os.ReadFile(h.store.Dir + "/" + job.ID + ".json")
	if strings.Contains(string(data), token) {
		t.Fatalf("the job file holds the token:\n%s", data)
	}
	for _, ev := range events {
		if strings.Contains(ev, token) {
			t.Fatalf("an event holds the token: %s", ev)
		}
	}
}

func TestCloudAccountReplacedInRun(t *testing.T) {
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	hz := b.addCloud("acc-hz", "Hetzner", accounts.Hetzner)
	hz.put("", "laptop", pubLine(h.oldPub))
	req := h.request()
	req.AccountIDs = []string{"acc-hz"}
	job, err := h.accountEngine(b).Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	a := accountJob(t, job, "acc-hz")
	if a.State != HostDone || a.Kind != AccountCloud || a.Cloud == nil || a.Cloud.State != cloud.ReplaceDone || len(a.Cloud.Changes) != 1 {
		t.Fatalf("account = %+v (%+v)", a, a.Cloud)
	}
	keys := hz.snapshot()
	if len(keys) != 1 || keys[0].Fingerprint != job.NewFingerprint || keys[0].Name != "laptop rossh 2026-12-08" {
		t.Fatalf("key list = %+v", keys)
	}
	// Rolling the account back puts the old key back under its name.
	if err := h.accountEngine(b).RollbackAccount(context.Background(), job.ID, "acc-hz"); err != nil {
		t.Fatal(err)
	}
	keys = hz.snapshot()
	if len(keys) != 1 || keys[0].Fingerprint != h.oldFP() || keys[0].Name != "laptop" {
		t.Fatalf("key list after rollback = %+v", keys)
	}
}

func TestCloudAWSMultiRegionPartialOutcomeThenRetryAndRevert(t *testing.T) {
	h := newHarness(t)
	b := newFakeAccounts()
	aws := b.addCloud("acc-aws", "AWS", accounts.AWS)
	aws.put("us-east-1", "deploy", pubLine(h.oldPub))
	aws.put("eu-west-1", "deploy", pubLine(h.oldPub))
	aws.put("eu-west-1", "other", h.other1)
	aws.failImport["eu-west-1"] = 1

	job, err := h.accountEngine(b).Start(context.Background(), StartRequest{KeyPath: h.keyPath, AccountIDs: []string{"acc-aws"}})
	if err != nil {
		t.Fatal(err)
	}
	a := accountJob(t, job, "acc-aws")
	if a.State != HostFailed || !strings.Contains(a.Error, "eu-west-1") || len(a.OldKeys) != 2 {
		t.Fatalf("account = %+v", a)
	}
	byRegion := map[string]cloud.KeyChange{}
	for _, c := range a.Cloud.Changes {
		byRegion[c.Region] = c
	}
	if c := byRegion["us-east-1"]; !c.Removed || c.NewKeyID == "" || c.Error != "" {
		t.Fatalf("us-east-1 = %+v", c)
	}
	if c := byRegion["eu-west-1"]; !c.Removed || c.NewKeyID != "" || c.Error == "" {
		t.Fatalf("eu-west-1 = %+v", c)
	}

	if err := h.accountEngine(b).RetryAccounts(context.Background(), job.ID, []string{"acc-aws"}); err != nil {
		t.Fatal(err)
	}
	a = accountJob(t, h.loadJob(job.ID), "acc-aws")
	if a.State != HostDone {
		t.Fatalf("after retry: %+v", a)
	}
	news := 0
	for _, k := range aws.snapshot() {
		switch k.Fingerprint {
		case h.oldFP():
			t.Fatalf("old key pair left: %+v", k)
		case job.NewFingerprint:
			news++
			if k.Name != "deploy" {
				t.Fatalf("new key pair named %q", k.Name)
			}
		}
	}
	if news != 2 {
		t.Fatalf("new key pairs = %d", news)
	}

	if err := h.accountEngine(b).RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	olds := 0
	for _, k := range aws.snapshot() {
		switch k.Fingerprint {
		case job.NewFingerprint:
			t.Fatalf("new key pair left after revert: %+v", k)
		case h.oldFP():
			olds++
			if k.Name != "deploy" {
				t.Fatalf("old key pair restored as %q", k.Name)
			}
		}
	}
	if olds != 2 {
		t.Fatalf("old key pairs after revert = %d", olds)
	}
}

func TestCloudAWSUncheckedRegionIsPartial(t *testing.T) {
	h := newHarness(t)
	b := newFakeAccounts()
	aws := b.addCloud("acc-aws", "AWS", accounts.AWS)
	aws.put("us-east-1", "deploy", pubLine(h.oldPub))
	aws.unchecked["ap-south-1"] = "AuthFailure"
	job, err := h.accountEngine(b).Start(context.Background(), StartRequest{KeyPath: h.keyPath, AccountIDs: []string{"acc-aws"}})
	if err != nil {
		t.Fatal(err)
	}
	a := accountJob(t, job, "acc-aws")
	if a.State != HostPartial || !slices.Equal(a.Cloud.UncheckedRegions, []string{"ap-south-1"}) {
		t.Fatalf("account = %+v (%+v)", a, a.Cloud)
	}
}

func TestCloudReplaceImportsWhereAnInterruptedRunDeletedUnrecorded(t *testing.T) {
	// A run that stopped right after deleting the old pair, before it
	// recorded the delete, must not leave the region without a key.
	_, oldLine, _, _ := mustGen(t)
	_, newLine, newPub, _ := mustGen(t)
	_, oldFP := normalized(oldLine)
	p := newFakeCloudAcct(accounts.AWS)
	p.put("us-east-1", "deploy", newLine) // already replaced
	prev := &cloud.Replacement{Changes: []cloud.KeyChange{
		{Region: "us-east-1", OldKeyID: "k1", OldName: "deploy", NewName: "deploy", NewKeyID: "key-501"},
		{Region: "eu-west-1", OldKeyID: "k2", OldName: "deploy", NewName: "deploy"}, // deleted, unrecorded
	}}
	rec, err := cloud.Replace(context.Background(), p, cloud.ReplaceRequest{
		Account: accounts.Account{ID: "a", Provider: accounts.AWS}, Previous: prev,
		OldFingerprint: oldFP, NewPublicKey: newLine, Now: func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != cloud.ReplaceDone {
		t.Fatalf("replacement = %+v", rec)
	}
	found := false
	for _, k := range p.snapshot() {
		if k.Region == "eu-west-1" && k.Name == "deploy" && k.Fingerprint == ssh.FingerprintSHA256(newPub) {
			found = true
		}
	}
	if !found {
		t.Fatalf("eu-west-1 has no key: %+v", p.snapshot())
	}
}

func mustGen(t *testing.T) ([]byte, string, ssh.PublicKey, string) {
	t.Helper()
	priv, line, pub, err := keys.Generate(keys.KeyEd25519, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, strings.TrimSpace(string(line)), pub, ssh.FingerprintSHA256(pub)
}

func TestPlanAccountsAndPreview(t *testing.T) {
	_, oldLine, _, oldFP := mustGen(t)
	_, otherLine, _, _ := mustGen(t)
	pk, _ := normalized(oldLine)
	listings := []AccountListing{
		{Account: accounts.Account{ID: "g", Provider: accounts.GitHub, Name: "Work"}, Kind: AccountGit, Endpoint: "git@github.com",
			GitKeys: []gitprov.Key{{ID: "1", Title: "Laptop", PublicKey: pk, Fingerprint: oldFP}}},
		{Account: accounts.Account{ID: "n", Provider: accounts.GitLab, Name: "Other"}, Kind: AccountGit,
			GitKeys: []gitprov.Key{{ID: "2", Title: "Desk", PublicKey: otherLine}}},
		{Account: accounts.Account{ID: "e", Provider: accounts.Bitbucket, Name: "Broken"}, Kind: AccountGit, Error: "the token was rejected"},
		{Account: accounts.Account{ID: "a", Provider: accounts.AWS, Name: "AWS"}, Kind: AccountCloud,
			CloudKeys:        []cloud.Key{{ID: "k", Name: "deploy", Region: "us-east-1", Fingerprint: oldFP}},
			Error:            "some regions could not be listed: ap-south-1: AuthFailure",
			UncheckedRegions: []string{"ap-south-1"}},
		{Account: accounts.Account{ID: "x", Provider: accounts.AWS, Name: "AWS 2"}, Kind: AccountCloud,
			Error: "some regions could not be listed: eu-west-1: AuthFailure", UncheckedRegions: []string{"eu-west-1"}},
	}
	plans := PlanAccounts(listings, oldFP, []string{"g", "e"}, testNow)
	want := map[string]struct {
		status     string
		selectable bool
	}{
		"g": {AccountHolds, true}, "n": {AccountNotHeld, false}, "e": {AccountUnknown, false},
		"a": {AccountHolds, true}, "x": {AccountUnknown, false},
	}
	for _, p := range plans {
		w := want[p.AccountID]
		if p.Status != w.status || p.Selectable != w.selectable {
			t.Errorf("%s: %s/%v, want %s/%v (%s)", p.AccountID, p.Status, p.Selectable, w.status, w.selectable, p.Reason)
		}
	}
	g := plans[0]
	if !g.Selected || len(g.Steps) != 3 || g.Steps[0].Action != "add" || !strings.Contains(g.Steps[0].Text, "Laptop (rossh 2026-12-08)") ||
		g.Steps[1].Action != "verify" || !strings.Contains(g.Steps[1].Text, "git@github.com") || g.Steps[2].Action != "remove" {
		t.Fatalf("git plan = %+v", g)
	}
	if e := plans[2]; !strings.Contains(e.Reason, "the token was rejected") || strings.Contains(e.Reason, "does not hold") {
		t.Fatalf("failed listing reported as %q", e.Reason)
	}
	if a := plans[3]; len(a.Steps) != 1 || a.Steps[0].Region != "us-east-1" || a.Steps[0].Action != "replace" || !strings.Contains(a.Reason, "ap-south-1") {
		t.Fatalf("aws plan = %+v", a)
	}

	p := Preview{Warnings: []string{}}
	p.AddAccounts(plans, []string{"g", "e", "missing"})
	if len(p.Accounts) != len(plans) || len(p.Warnings) != 2 || !strings.Contains(p.Warnings[0], "Broken cannot be updated") || !strings.Contains(p.Warnings[1], "missing") {
		t.Fatalf("preview warnings = %q", p.Warnings)
	}
}

func TestOldJobsWithoutAccountsLoadAndFinalizeUnchanged(t *testing.T) {
	st := writeV1(t)
	j, err := st.Load(v1ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Accounts != nil || j.AccountIndex("anything") != -1 || j.Finalize.ForcedAccounts != nil {
		t.Fatalf("v1 job = %+v", j)
	}
	if err := st.Save(j); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(st.Dir + "/" + v1ID + ".json")
	if strings.Contains(string(data), `"accounts"`) || strings.Contains(string(data), "forcedAccounts") {
		t.Fatalf("saved v1 job gained account fields:\n%s", data)
	}

	// A host-only rotation writes no account fields and finishes as
	// before, with a backend configured or not.
	h := newHarness(t, "config:a")
	b := newFakeAccounts()
	b.addGit("acc-gh", "Work GitHub").put("Laptop", pubLine(h.oldPub))
	e := h.accountEngine(b)
	job := h.start(e)
	if err := e.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(h.store.Dir + "/" + job.ID + ".json")
	if strings.Contains(string(data), `"accounts"`) || strings.Contains(string(data), "forcedAccounts") {
		t.Fatalf("host-only job has account fields:\n%s", data)
	}
	if b.git["acc-gh"].count("add") != 0 {
		t.Fatal("an account that was not selected was changed")
	}
}

func TestLockAccountExcludesWithinProcess(t *testing.T) {
	unlock, err := LockAccount(context.Background(), nil, "acc-lock")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := LockAccount(ctx, nil, "acc-lock"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second lock: %v", err)
	}
	other, err := LockAccount(context.Background(), nil, "acc-other")
	if err != nil {
		t.Fatal(err)
	}
	other()
	unlock()
	unlock() // harmless
	again, err := LockAccount(context.Background(), nil, "acc-lock")
	if err != nil {
		t.Fatal(err)
	}
	again()
}
