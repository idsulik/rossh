package app

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
)

// These tests run accounts as rotation targets through the bindings and the
// real backend, against the httptest GitHub API of accounts_test.go, with
// ~/.ssh and the data directory in temporary directories.

// waitJob waits until the job leaves JobRunning and returns it.
func (h *harness) waitJob(id string) *rotation.Job {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		j, err := h.r.Store.Load(id)
		if err == nil && j.State != rotation.JobRunning {
			h.r.mu.Lock()
			busy := h.r.active[id]
			h.r.mu.Unlock()
			if !busy {
				return j
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("job %s did not finish", id)
	return nil
}

func TestStartRotationWithAccountTargetThroughBindings(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	id := v.Account.ID
	// The live key (the new key of the harness's finished rotation) is on
	// the account; rotate it again, on the account only.
	_, newLine, _ := mustKey(t, h)
	h.api.mu.Lock()
	h.api.addLocked("This laptop", newLine)
	h.api.mu.Unlock()
	keyPath := filepath.Join(h.r.SSHDir, "id_ed25519")

	plans, err := h.app.RotationAccounts(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 || !plans[0].Selectable || plans[0].Status != rotation.AccountHolds || len(plans[0].Steps) != 3 {
		t.Fatalf("plans = %+v", plans)
	}
	h.ver.want = ""
	jobID, err := h.app.StartRotation(rotation.StartRequest{KeyPath: keyPath, AccountIDs: []string{id}, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	job := h.waitJob(jobID)
	a := job.Accounts[0]
	if job.State != rotation.JobAwaitingFinalize || len(job.Accounts) != 1 || a.State != rotation.HostDone || !a.Verified {
		t.Fatalf("job %s, account %+v", job.State, a)
	}
	if h.ver.got != job.NewFingerprint {
		t.Fatalf("verified with %s, want the staged new key %s", h.ver.got, job.NewFingerprint)
	}
	fps := h.api.fingerprints()
	if fps[h.newFP] || !fps[job.NewFingerprint] || !fps[h.oldFP] {
		t.Fatalf("keys on the account = %v", fps)
	}

	// The account is a target: the post-rotation replacement refuses it,
	// even once the rotation is finished.
	if err := h.app.FinalizeJob(jobID, false); err != nil {
		t.Fatal(err)
	}
	before := h.log.String()
	if _, err := h.app.ReplaceOnAccount(jobID, id); err == nil || !strings.Contains(err.Error(), "updated by the run") {
		t.Fatalf("replace on a target account: %v", err)
	}
	if h.log.String() != before {
		t.Fatalf("the provider was contacted: %q", strings.TrimPrefix(h.log.String(), before))
	}
	// Rolling the account back after finishing keeps the verified new key.
	if err := h.app.RollbackAccount(jobID, id); err != nil {
		t.Fatal(err)
	}
	j, _ := h.r.Store.Load(jobID)
	if j.Accounts[0].State != rotation.HostRolledBack || !j.Accounts[0].KeptNewKey {
		t.Fatalf("account after rollback = %+v", j.Accounts[0])
	}
	if fps := h.api.fingerprints(); !fps[h.newFP] || !fps[job.NewFingerprint] {
		t.Fatalf("keys after rollback = %v", fps)
	}
	h.assertNoToken(j, plans)
}

func TestReplaceOnAccountStillWorksForNonTargetAccounts(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	// The finished rotation updated another account in its run.
	job, _ := h.r.Store.Load(h.jobID)
	job.Accounts = []rotation.AccountJob{{AccountID: "someone-else", Provider: accounts.GitHub, Name: "Other", State: rotation.HostDone}}
	if err := h.r.Store.Save(job); err != nil {
		t.Fatal(err)
	}
	rec, err := h.app.ReplaceOnAccount(h.jobID, v.Account.ID)
	if err != nil || rec.State != gitprov.ReplaceDone {
		t.Fatalf("replace on a non-target account: %+v, %v", rec, err)
	}
}

func TestSettingsRemoveStillRefusesStagedKey(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	priv, line, _, err := keys.Generate(keys.KeyEd25519, 0, "staged", nil)
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(h.r.SSHDir, "id_rsa"+rotation.StagedSuffix)
	if err := os.WriteFile(staged, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	h.api.mu.Lock()
	keyID := h.api.addLocked("New (rossh)", strings.TrimSpace(string(line)))
	h.api.mu.Unlock()
	l := h.accountKeyList(v.Account.ID)
	var fp string
	for _, k := range l.Keys {
		if k.Title == "New (rossh)" {
			fp = k.Fingerprint
		}
	}
	rem, err := h.app.RemoveAccountKey(v.Account.ID, strconv.Itoa(keyID), fp)
	if !gitprov.IsRefused(err) || !strings.Contains(err.Error(), rotation.StagedSuffix) {
		t.Fatalf("remove a staged key: %+v, %v", rem, err)
	}
}

func TestDemoRotationWithAccounts(t *testing.T) {
	d := newDemoBackend(func(string, any) {}, NewBroker(nil, nil), false)
	ctx := context.Background()
	rsa := d.keyPath("id_rsa")
	d.unlocked[rsa] = true // id_rsa is encrypted; its passphrase was given
	plans, err := d.rotationAccounts(ctx, rsa)
	if err != nil {
		t.Fatal(err)
	}
	var holders []string
	for _, p := range plans {
		if p.Selectable {
			holders = append(holders, p.AccountID)
		}
		if p.Status == rotation.AccountUnknown && p.Reason == "" {
			t.Fatalf("unknown account without a reason: %+v", p)
		}
	}
	if len(holders) < 2 {
		t.Fatalf("demo holders = %v (plans %+v)", holders, plans)
	}
	github, gitlab := holders[0], holders[1]
	id, err := d.startRotation(ctx, rotation.StartRequest{KeyPath: rsa, AccountIDs: []string{github, gitlab}})
	if err != nil {
		t.Fatal(err)
	}
	job := waitDemoJob(t, d, id)
	byID := map[string]rotation.AccountJob{}
	for _, a := range job.Accounts {
		byID[a.AccountID] = a
	}
	if byID[github].State != rotation.HostDone {
		t.Fatalf("GitHub = %+v", byID[github])
	}
	if a := byID[gitlab]; a.State != rotation.HostFailed || !strings.Contains(a.Error, "removed again") {
		t.Fatalf("GitLab = %+v", a)
	}
	if err := d.retryTargets(ctx, id, nil, []string{gitlab}); err != nil {
		t.Fatal(err)
	}
	job = waitDemoJob(t, d, id)
	for _, a := range job.Accounts {
		if a.State != rotation.HostDone {
			t.Fatalf("after retry: %+v", a)
		}
	}
	if err := d.finalizeJob(ctx, id, false); err != nil {
		t.Fatal(err)
	}
}

func waitDemoJob(t *testing.T, d *demoBackend, id string) *rotation.Job {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		j := d.jobs[id]
		done := j != nil && j.State != rotation.JobRunning && !d.active[id]
		var snap *rotation.Job
		if done {
			snap = j.Clone()
		}
		d.mu.Unlock()
		if done {
			return snap
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("demo job %s did not finish", id)
	return nil
}

func TestPreviewRotationListsAccounts(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	_, newLine, _ := mustKey(t, h)
	h.api.mu.Lock()
	h.api.addLocked("This laptop", newLine)
	h.api.mu.Unlock()
	keyPath := filepath.Join(h.r.SSHDir, "id_ed25519")
	p, err := h.app.PreviewRotation(rotation.StartRequest{KeyPath: keyPath, AccountIDs: []string{v.Account.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Hosts) != 0 || len(p.Accounts) != 1 || !p.Accounts[0].Selected || !p.Accounts[0].Selectable || len(p.Warnings) != 0 {
		t.Fatalf("preview = %+v", p)
	}
	if got := h.log.String(); strings.Contains(got, "add") || strings.Contains(got, "delete") {
		t.Fatalf("a preview changed the account: %q", got)
	}
}
