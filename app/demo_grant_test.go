package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/rotation"
)

// waitJob waits until a demo job is no longer running in the background.
func waitJob(t *testing.T, d *demoBackend, id string) *rotation.Job {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		j, busy := d.jobs[id].Clone(), d.active[id]
		d.mu.Unlock()
		if !busy && j.State != rotation.JobRunning {
			return j
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("job %s did not finish", id)
	return nil
}

func demoHostState(t *testing.T, j *rotation.Job, alias string) rotation.HostJob {
	t.Helper()
	for _, h := range j.Hosts {
		if h.Alias == alias {
			return h
		}
	}
	t.Fatalf("no host %s in job", alias)
	return rotation.HostJob{}
}

func TestDemoGrantScenario(t *testing.T) {
	d := newDemoBackend(func(string, any) {}, NewBroker(nil, nil), false)
	ctx := context.Background()

	if _, err := d.githubKeys(ctx, "someone-else"); !errors.Is(err, gitprov.ErrNoSuchGitHubUser) {
		t.Errorf("unknown login: %v", err)
	}
	ks, err := d.githubKeys(ctx, demoGitHubLogin)
	if err != nil || len(ks) != 2 || ks[0].Comment != demoGitHubLogin+"@github" {
		t.Fatalf("github keys: %v %+v", err, ks)
	}
	id := func(alias string) string { return "config:" + alias }

	// First key, no expiry: web-1 already has it, api fails once.
	req := rotation.GrantRequest{
		Keys:        []rotation.GrantKeyInput{{PublicKey: ks[0].PublicKey, Comment: "casey@laptop"}},
		HostIDs:     []string{id("web-1"), id("api"), id("ci-runner")},
		Label:       "Casey, on-call",
		Source:      rotation.GrantSourceGitHub,
		GitHubLogin: demoGitHubLogin,
	}
	jobID, err := d.startGrant(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	j := waitJob(t, d, jobID)
	if j.State != rotation.JobCompleted || !j.IsGrant() {
		t.Fatalf("job %s %s", j.Kind, j.State)
	}
	if h := demoHostState(t, j, "web-1"); h.State != rotation.HostAlreadyPresent {
		t.Errorf("web-1: %s %q", h.State, h.Error)
	}
	if h := demoHostState(t, j, "api"); h.State != rotation.HostFailed || !strings.Contains(h.Error, "removed again") {
		t.Errorf("api: %s %q", h.State, h.Error)
	}
	if h := demoHostState(t, j, "ci-runner"); h.State != rotation.HostDone || len(h.GrantLines) != 1 {
		t.Errorf("ci-runner: %s %q", h.State, h.Error)
	}
	if err := d.retryHosts(ctx, jobID, []string{id("api")}); err != nil {
		t.Fatal(err)
	}
	if h := demoHostState(t, waitJob(t, d, jobID), "api"); h.State != rotation.HostDone {
		t.Errorf("api after retry: %s %q", h.State, h.Error)
	}
	if err := d.rollbackHost(ctx, jobID, id("web-1")); err == nil {
		t.Error("rollback of an already present host accepted")
	}
	if err := d.rollbackHost(ctx, jobID, id("ci-runner")); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	_, still := d.hostByAlias("ci-runner").authorized[ks[0].Fingerprint]
	_, kept := d.hostByAlias("web-1").authorized[ks[0].Fingerprint]
	d.mu.Unlock()
	if still || !kept {
		t.Errorf("after rollback: ci-runner still has the key %v, web-1 kept it %v", still, kept)
	}

	// Second key with an expiry: db-1 runs OpenSSH 7.9 and is skipped.
	req.Keys = []rotation.GrantKeyInput{{PublicKey: ks[1].PublicKey, Comment: "casey@desktop"}}
	req.HostIDs = []string{id("db-1"), id("ci-runner")}
	req.Expires = time.Now().AddDate(0, 1, 0).Format(time.DateOnly)
	jobID, err = d.startGrant(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	j = waitJob(t, d, jobID)
	if h := demoHostState(t, j, "db-1"); h.State != rotation.HostSkipped || !strings.Contains(h.Error, "server does not support expiry-time; not granted") {
		t.Errorf("db-1: %s %q", h.State, h.Error)
	}
	if h := demoHostState(t, j, "ci-runner"); h.State != rotation.HostDone || !strings.Contains(h.GrantLines[0], `expiry-time="`) {
		t.Errorf("ci-runner: %s %q %q", h.State, h.Error, h.GrantLines)
	}
	if err := d.revertJob(ctx, jobID); err != nil {
		t.Fatal(err)
	}
	if j := waitJob(t, d, jobID); j.State != rotation.JobReverted {
		t.Errorf("revert: %s", j.State)
	}
	if err := d.finalizeJob(ctx, jobID, true); !errors.Is(err, rotation.ErrNotApplicable) {
		t.Errorf("finalize a grant: %v", err)
	}
}
