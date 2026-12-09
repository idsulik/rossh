package rotation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

// newRemoveHarness is a harness for remove jobs. The user holds the old key
// (K): default-mode sessions log in with it and hand out its signer. The
// key to remove is usually other1 (a key the user does not hold). Every
// event and every write is still checked against the lockout invariant: each
// host accepts K.
func newRemoveHarness(t *testing.T, hostIDs ...string) *harness {
	t.Helper()
	h := newHarness(t, hostIDs...)
	s, err := keys.LoadSigner(h.keyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.net.signers = map[string]ssh.Signer{ssh.FingerprintSHA256(s.PublicKey()): s}
	return h
}

func lineFP(t *testing.T, line string) string {
	t.Helper()
	return ssh.FingerprintSHA256(parsePub(t, line))
}

func (h *harness) removeRequest(fp string, hostIDs ...string) RemoveRequest {
	if len(hostIDs) == 0 {
		for _, host := range h.hosts {
			hostIDs = append(hostIDs, host.ID)
		}
	}
	return RemoveRequest{Fingerprint: fp, HostIDs: hostIDs, Reason: "Former employee"}
}

func (h *harness) setData(id, data string) {
	h.net.with(func() { h.net.servers[id].data = []byte(data) })
}

// dupFile holds the target three times, once with options and a different
// comment, between other lines.
func (h *harness) dupFile() string {
	return "# managed by hand\n" + h.other1 + "\n" + h.oldLine + "\n\n" +
		`from="10.0.0.0/8",no-pty ` + h.other1 + " second copy\n" + h.other2 + "\n" + h.other1 + "\n"
}

// dupFileRemoved is dupFile without the target.
func (h *harness) dupFileRemoved() string {
	return "# managed by hand\n" + h.oldLine + "\n\n" + h.other2 + "\n"
}

// onlyKeys records the fingerprint of every Only-mode login.
type onlyKeys struct {
	mu  sync.Mutex
	fps []string
}

func (o *onlyKeys) hook(fail func(hostID string) error) func(string, sshclient.AuthMode) error {
	return func(hostID string, mode sshclient.AuthMode) error {
		if mode.Only == nil {
			return nil
		}
		o.mu.Lock()
		o.fps = append(o.fps, ssh.FingerprintSHA256(mode.Only.PublicKey()))
		o.mu.Unlock()
		if fail != nil {
			return fail(hostID)
		}
		return nil
	}
}

func (o *onlyKeys) get() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.fps)
}

func failVerifyOn(ids ...string) func(string) error {
	return func(hostID string) error {
		if slices.Contains(ids, hostID) {
			return errors.New("fake: connection reset during verification")
		}
		return nil
	}
}

func TestRemoveHappyPathRemovesEveryLineAndKeepsOtherBytes(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	target := lineFP(t, h.other1)
	origA := h.defaultFile()
	h.setData("config:b", h.dupFile())
	var only onlyKeys
	h.net.onConnect = only.hook(nil)

	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(target))
	if err != nil {
		t.Fatal(err)
	}
	if job.Kind != JobKindRemove || job.RemoveFingerprint != target || job.State != JobCompleted {
		t.Fatalf("job kind %q fingerprint %q state %s", job.Kind, job.RemoveFingerprint, job.State)
	}
	if job.Reason != "Former employee" {
		t.Errorf("reason %q", job.Reason)
	}
	wantA := strings.Replace(origA, h.other1+"\n", "", 1)
	for id, want := range map[string]string{"config:a": wantA, "config:b": h.dupFileRemoved()} {
		hj := hostJob(t, job, id)
		if hj.State != HostDone || hj.Error != "" {
			t.Fatalf("%s: state %s error %q", id, hj.State, hj.Error)
		}
		if got := h.data(id); got != want {
			t.Errorf("%s: file =\n%q\nwant\n%q", id, got, want)
		}
		if hj.VerifiedWith != h.oldFP() {
			t.Errorf("%s: verified with %q, want the session key %q", id, hj.VerifiedWith, h.oldFP())
		}
		s := h.server(id)
		if len(s.writes) != 1 {
			t.Errorf("%s: %d writes, want 1", id, len(s.writes))
		}
		if hj.BackupPath == "" || len(s.backups) != 1 {
			t.Errorf("%s: backup %q, %d backups", id, hj.BackupPath, len(s.backups))
		}
	}
	if hj := hostJob(t, job, "config:a"); !slices.Equal(hj.OldLines, []string{h.other1}) || !slices.Equal(hj.OldLineIndexes, []int{1}) || hj.OldLineIndex != 1 {
		t.Errorf("config:a: OldLines %q at %v (%d)", hj.OldLines, hj.OldLineIndexes, hj.OldLineIndex)
	}
	hb := hostJob(t, job, "config:b")
	wantLines := []string{h.other1, `from="10.0.0.0/8",no-pty ` + h.other1 + " second copy", h.other1}
	if !slices.Equal(hb.OldLines, wantLines) || !slices.Equal(hb.OldLineIndexes, []int{1, 4, 6}) {
		t.Errorf("config:b: OldLines %q at %v", hb.OldLines, hb.OldLineIndexes)
	}
	if b := h.server("config:b").backups[hb.BackupPath]; string(b) != h.dupFile() {
		t.Errorf("config:b: backup %q", b)
	}
	// Verification used exactly the key the edit session logged in with.
	if got := only.get(); !slices.Equal(got, []string{h.oldFP(), h.oldFP()}) {
		t.Errorf("Only logins with %q, want the session key twice", got)
	}

	// Local keys, ssh_config and the agent are never touched.
	if b, _ := os.ReadFile(h.keyPath); string(b) != string(h.oldPriv) {
		t.Error("local private key changed")
	}
	if b, _ := os.ReadFile(h.keyPath + ".pub"); string(b) != string(h.oldPubF) {
		t.Error("local public key changed")
	}
	entries, err := os.ReadDir(h.sshDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("~/.ssh holds %q, want only the key pair", names)
	}
	if ks, _ := h.agent.List(); len(ks) != 0 {
		t.Errorf("agent holds %d keys", len(ks))
	}

	stored := h.loadJob(job.ID)
	if stored.Kind != JobKindRemove || stored.State != JobCompleted || stored.RemoveFingerprint != target {
		t.Errorf("stored job kind %q state %s", stored.Kind, stored.State)
	}
}

func TestRemoveGuardsRefuseWithoutWriting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(h *harness) string // returns the fingerprint to remove
		want  string
	}{
		{
			name:  "the key the session logged in with",
			setup: func(h *harness) string { return h.oldFP() },
			want:  "is the key rossh logged in with",
		},
		{
			name: "the only key left in the file",
			setup: func(h *harness) string {
				h.setData("config:a", h.other1+"\n")
				h.net.with(func() { h.net.servers["config:a"].AlsoAccept = map[string]bool{h.oldFP(): true} })
				return lineFP(t, h.other1)
			},
			want: "only key",
		},
		{
			name: "the session key is not in the file",
			setup: func(h *harness) string {
				h.setData("config:a", h.other1+"\n"+h.other2+"\n")
				h.net.with(func() { h.net.servers["config:a"].AlsoAccept = map[string]bool{h.oldFP(): true} })
				return lineFP(t, h.other1)
			},
			want: "cannot prove",
		},
		{
			name: "no usable local key to verify",
			setup: func(h *harness) string {
				h.net.with(func() { h.net.servers["config:a"].NoAuthedSigner = true })
				return lineFP(t, h.other1)
			},
			want: "no usable local key",
		},
		{
			name:  "the key is not in the file",
			setup: func(h *harness) string { return lineFP(t, otherKeyLine(t, "stranger")) },
			want:  "nothing to remove",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRemoveHarness(t, "config:a")
			fp := tc.setup(h)
			orig := h.data("config:a")

			job, err := h.engine().StartRemove(context.Background(), h.removeRequest(fp))
			if err != nil {
				t.Fatal(err)
			}
			hj := hostJob(t, job, "config:a")
			if hj.State != HostSkipped || !strings.Contains(hj.Error, tc.want) {
				t.Fatalf("state %s error %q, want skipped with %q", hj.State, hj.Error, tc.want)
			}
			s := h.server("config:a")
			if s.writeCalls != 0 || len(s.backups) != 0 || hj.BackupPath != "" {
				t.Errorf("%d writes, %d backups (%q)", s.writeCalls, len(s.backups), hj.BackupPath)
			}
			if s.onlyConnects != 0 {
				t.Errorf("%d verification logins", s.onlyConnects)
			}
			if got := h.data("config:a"); got != orig {
				t.Errorf("file changed:\n%q", got)
			}
			if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err == nil {
				t.Error("RollbackHost of a skipped host succeeded")
			}
		})
	}
}

// A host skipped by a guard is retried once the condition is gone.
func TestRemoveSkippedHostIsRetryable(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].NoAuthedSigner = true })
	target := lineFP(t, h.other1)
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(target))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostSkipped {
		t.Fatalf("state %s", hj.State)
	}
	h.net.with(func() { h.net.servers["config:a"].NoAuthedSigner = false })
	if err := h.engine().Retry(context.Background(), job.ID, []string{"config:a"}); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error != "" {
		t.Fatalf("after retry: %s %q", hj.State, hj.Error)
	}
	if countFP(h.data("config:a"), target) != 0 {
		t.Errorf("key still present:\n%s", h.data("config:a"))
	}
}

func TestRemoveVerifyFailurePutsLinesBackThroughOpenSession(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	h.setData("config:a", h.dupFile())
	var only onlyKeys
	h.net.onConnect = only.hook(failVerifyOn("config:a"))
	target := lineFP(t, h.other1)

	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(target))
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "connection reset") || !strings.Contains(hj.Error, "put back") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != h.dupFile() {
		t.Errorf("file not restored:\n%q\nwant\n%q", got, h.dupFile())
	}
	s := h.server("config:a")
	if len(s.writes) != 2 || s.writes[0].session != s.writes[1].session {
		t.Errorf("writes %d; the restore must go through the editing session", len(s.writes))
	}
	if s.defaultConnects != 1 {
		t.Errorf("%d default logins, want only the editing session", s.defaultConnects)
	}
	if b := hostJob(t, job, "config:b"); b.State != HostDone {
		t.Errorf("other host: %s %q", b.State, b.Error)
	}

	// A failed host is retryable.
	h.net.onConnect = nil
	if err := h.engine().Retry(context.Background(), job.ID, []string{"config:a"}); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone {
		t.Fatalf("after retry: %s %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != h.dupFileRemoved() {
		t.Errorf("after retry:\n%q", got)
	}
}

// When the file changed after the removal, the lines go back surgically:
// each at its original position, the other change kept.
func TestRemoveVerifyFailureRestoreIsSurgical(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	h.setData("config:a", h.dupFile())
	extra := otherKeyLine(t, "added meanwhile")
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.OnWrite = func(n int) {
			if n == 1 {
				h.net.with(func() { s.data = append(s.data, []byte(extra+"\n")...) })
			}
		}
	})
	h.net.onConnect = (&onlyKeys{}).hook(failVerifyOn("config:a"))

	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostFailed {
		t.Fatalf("state %s %q", hj.State, hj.Error)
	}
	if got, want := h.data("config:a"), h.dupFile()+extra+"\n"; got != want {
		t.Errorf("file =\n%q\nwant\n%q", got, want)
	}
}

func TestRemoveFailedWriteChangesNothing(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	orig := h.data("config:a")
	h.net.with(func() { h.net.servers["config:a"].FailWriteN = 1 })
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "injected write failure") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != orig {
		t.Errorf("file changed:\n%q", got)
	}
	if h.server("config:a").onlyConnects != 0 {
		t.Error("verified although nothing was removed")
	}
}

// A timed-out removal that is learned not to have landed changed nothing.
func TestRemoveTimedOutWriteKnownNotLanded(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	orig := h.data("config:a")
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.LateWriteN, s.LateDelay, s.LateFails = 1, 300*time.Millisecond, true
	})
	e := h.engine()
	e.HostTimeout = 150 * time.Millisecond
	job, err := e.StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	h.net.late.Wait()
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "nothing was changed") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != orig {
		t.Errorf("file changed:\n%q", got)
	}
	if h.server("config:a").onlyConnects != 0 {
		t.Error("verified although nothing was removed")
	}
}

// A timed-out removal is settled through its PendingWriteError. Only a
// write known to have landed counts as removed; an unknown outcome is never
// reported as done, failed or restored.
func TestRemoveTimedOutWriteIsSettled(t *testing.T) {
	for _, tc := range []struct {
		name       string
		unknown    bool
		failVerify bool
	}{
		{"landed late", false, false},
		{"outcome unknown, key verified", true, false},
		{"outcome unknown, verification fails", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRemoveHarness(t, "config:a")
			target := lineFP(t, h.other1)
			want := strings.Replace(h.defaultFile(), h.other1+"\n", "", 1)
			h.net.with(func() {
				s := h.net.servers["config:a"]
				s.LateWriteN, s.LateDelay, s.LateUnknown = 1, 300*time.Millisecond, tc.unknown
			})
			if tc.failVerify {
				h.net.onConnect = (&onlyKeys{}).hook(failVerifyOn("config:a"))
			}
			e := h.engine()
			e.HostTimeout = 150 * time.Millisecond

			job, err := e.StartRemove(context.Background(), h.removeRequest(target))
			if err != nil {
				t.Fatal(err)
			}
			h.net.late.Wait()
			hj := hostJob(t, job, "config:a")
			switch {
			case !tc.unknown:
				if hj.State != HostDone || hj.Error != "" {
					t.Fatalf("state %s %q, want done once the late write is known to have landed", hj.State, hj.Error)
				}
			case tc.failVerify:
				if hj.State != HostRemoving || !strings.Contains(hj.Error, "cannot confirm") || strings.Contains(hj.Error, "were put back") {
					t.Fatalf("state %s error %q; want removing, saying the lines cannot be confirmed back", hj.State, hj.Error)
				}
			default:
				if hj.State != HostRemoving || !strings.Contains(hj.Error, "unknown") {
					t.Fatalf("state %s error %q; want removing with an unknown outcome", hj.State, hj.Error)
				}
			}
			if !tc.unknown {
				if got := h.data("config:a"); got != want {
					t.Errorf("file =\n%q", got)
				}
				return
			}
			// The late write landed in the end; a retry proves the result.
			h.net.onConnect = nil
			if err := h.engine().Resume(context.Background(), job.ID); err != nil {
				t.Fatal(err)
			}
			if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error != "" {
				t.Fatalf("after resume: %s %q", hj.State, hj.Error)
			}
			if got := h.data("config:a"); got != want {
				t.Errorf("file after resume =\n%q", got)
			}
		})
	}
}

// The server drops right after the removal: neither the verification nor
// the restore gets through. The host stays removing (never done or failed)
// and Resume finishes it once the server is back.
func TestRemoveDropAfterWriteThenResume(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	target := lineFP(t, h.other1)
	h.net.with(func() { h.net.servers["config:a"].DropAfterWriteN = 1 })

	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(target))
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostRemoving || !strings.Contains(hj.Error, "could not be put back") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.offline, s.DropAfterWriteN = false, 0
	})
	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error != "" {
		t.Fatalf("after resume: %s %q", hj.State, hj.Error)
	}
	if countFP(h.data("config:a"), target) != 0 || h.server("config:a").writeCalls != 1 {
		t.Errorf("file after resume (%d writes):\n%s", h.server("config:a").writeCalls, h.data("config:a"))
	}
}

// Cancelling the job after the removal was written does not stop the
// verification.
func TestRemoveCancelAfterWriteStillVerifies(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.net.with(func() { h.net.servers["config:a"].OnWrite = func(int) { cancel() } })

	job, err := h.engine().StartRemove(ctx, h.removeRequest(lineFP(t, h.other1)))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostDone {
		t.Fatalf("state %s %q", hj.State, hj.Error)
	}
	if job.State != JobRunning {
		t.Errorf("job state %s", job.State)
	}
}

func TestRemoveRollbackHostRestoresExactBytes(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	h.setData("config:a", h.dupFile())
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostDone {
		t.Fatalf("state %s %q", hj.State, hj.Error)
	}
	e := h.engine()
	e.SSHDir = "" // a remove job needs nothing local
	if err := e.RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:a"); got != h.dupFile() {
		t.Errorf("file =\n%q\nwant\n%q", got, h.dupFile())
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostRolledBack || hj.Error != "" {
		t.Errorf("state %s %q", hj.State, hj.Error)
	}
	if err := e.RollbackHost(context.Background(), job.ID, "config:a"); err == nil {
		t.Error("second rollback succeeded")
	}
	if err := e.Retry(context.Background(), job.ID, []string{"config:a"}); err == nil {
		t.Error("retry of a rolled-back host succeeded")
	}
}

// A rollback after the file changed re-inserts the lines surgically.
func TestRemoveRollbackIsSurgical(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	h.setData("config:a", h.dupFile())
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	extra := otherKeyLine(t, "added later")
	h.setData("config:a", h.data("config:a")+extra+"\n")
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if got, want := h.data("config:a"), h.dupFile()+extra+"\n"; got != want {
		t.Errorf("file =\n%q\nwant\n%q", got, want)
	}
}

func TestRemoveRevertJobRestoresEveryHost(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b", "config:c")
	target := lineFP(t, h.other1)
	h.setData("config:a", h.dupFile())
	origB := h.data("config:b")
	origC := h.oldLine + "\n" + h.other2 + "\n" // no target: skipped
	h.setData("config:c", origC)
	h.net.onConnect = (&onlyKeys{}).hook(failVerifyOn("config:b"))

	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(target))
	if err != nil {
		t.Fatal(err)
	}
	if got := hostStates(job); !slices.Equal(got, []string{"config:a=done", "config:b=failed", "config:c=skipped"}) {
		t.Fatalf("states %v", got)
	}
	h.net.onConnect = nil
	e := h.engine()
	e.SSHDir = ""
	if err := e.RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"config:a": h.dupFile(), "config:b": origB, "config:c": origC} {
		if got := h.data(id); got != want {
			t.Errorf("%s: file =\n%q\nwant\n%q", id, got, want)
		}
	}
	j := h.loadJob(job.ID)
	if j.State != JobReverted {
		t.Errorf("job state %s", j.State)
	}
	if got := hostStates(j); !slices.Equal(got, []string{"config:a=rolled_back", "config:b=rolled_back", "config:c=skipped"}) {
		t.Errorf("states %v", got)
	}
	if n := len(h.server("config:b").writes); n != 2 {
		t.Errorf("config:b: %d writes; it was already restored, so the revert should not write", n)
	}
	if h.server("config:c").writeCalls != 0 {
		t.Error("the skipped host was written")
	}
}

func TestRemoveRevertStopsWhenAHostCannotBeRolledBack(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	h.net.with(func() { h.net.servers["config:b"].offline = true })
	if err := h.engine().RevertJob(context.Background(), job.ID); err == nil {
		t.Fatal("revert succeeded with an unreachable host")
	}
	if j := h.loadJob(job.ID); j.State != JobCompleted {
		t.Fatalf("job state %s", j.State)
	}
	h.net.with(func() { h.net.servers["config:b"].offline = false })
	if err := h.engine().RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	if j := h.loadJob(job.ID); j.State != JobReverted {
		t.Fatalf("job state %s", j.State)
	}
}

func TestRemoveJobRefusesLocalOperations(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		if err := h.engine().Finalize(context.Background(), job.ID, force); !errors.Is(err, ErrNotApplicable) {
			t.Errorf("Finalize(force=%v) = %v, want ErrNotApplicable", force, err)
		}
	}
	if err := h.engine().DeleteArchivedKey(job.ID); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("DeleteArchivedKey = %v, want ErrNotApplicable", err)
	}
	if j := h.loadJob(job.ID); j.State != JobCompleted || j.Finalize != nil {
		t.Errorf("job changed: state %s finalize %+v", j.State, j.Finalize)
	}
}

func TestRemoveCleanupBackups(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.engine().CleanupBackups(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(h.server("config:a").backups); n != 0 {
		t.Errorf("%d backups left", n)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.BackupPath != "" {
		t.Errorf("backup path %q", hj.BackupPath)
	}
}

func TestRemoveUnsupportedHostsAreNotWritten(t *testing.T) {
	h := newRemoveHarness(t, "config:sym", "config:owner")
	h.net.with(func() {
		h.net.servers["config:sym"].symlink = true
		h.net.servers["config:owner"].BackupErr = fmt.Errorf("backup: .ssh/authorized_keys %w", remote.ErrForeignOwner)
	})
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"config:sym": "symbolic link", "config:owner": "another user"} {
		hj := hostJob(t, job, id)
		if hj.State != HostUnsupported || !strings.Contains(hj.Error, want) {
			t.Errorf("%s: state %s error %q", id, hj.State, hj.Error)
		}
		if s := h.server(id); s.writeCalls != 0 || s.onlyConnects != 0 {
			t.Errorf("%s: %d writes, %d verifications", id, s.writeCalls, s.onlyConnects)
		}
	}
}

func TestStartRemoveValidates(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b", "config:r")
	target := lineFP(t, h.other1)
	e := h.engine()
	ctx := context.Background()

	for name, req := range map[string]RemoveRequest{
		"no fingerprint":  {HostIDs: []string{"config:a"}},
		"MD5 fingerprint": {Fingerprint: "MD5:12:34", HostIDs: []string{"config:a"}},
		"no hosts":        {Fingerprint: target},
		"unknown host":    {Fingerprint: target, HostIDs: []string{"config:zz"}},
	} {
		if _, err := e.StartRemove(ctx, req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	saved := h.hosts[1].Endpoint
	h.hosts[1].Endpoint = h.hosts[0].Endpoint
	if _, err := e.StartRemove(ctx, h.removeRequest(target, "config:a", "config:b")); !errors.Is(err, ErrDuplicateEndpoint) {
		t.Errorf("duplicate endpoints: %v", err)
	}
	h.hosts[1].Endpoint = saved

	// An unfinished rotation still depends on its old and new keys.
	rot, err := e.Start(ctx, h.request("config:r"))
	if err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{rot.OldKey.Fingerprint, rot.NewFingerprint} {
		if _, err := e.StartRemove(ctx, h.removeRequest(fp, "config:a")); err == nil || !strings.Contains(err.Error(), rot.ID) {
			t.Errorf("removing %s during rotation %s: %v", fp, rot.ID, err)
		}
	}

	// An interrupted remove job of the same key blocks a second one.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	first, err := e.StartRemove(cctx, h.removeRequest(target, "config:a"))
	if !errors.Is(err, context.Canceled) || first == nil || first.State != JobRunning {
		t.Fatalf("cancelled start: %v %+v", err, first)
	}
	if _, err := e.StartRemove(ctx, h.removeRequest(target, "config:b")); err == nil || !strings.Contains(err.Error(), first.ID) {
		t.Errorf("second remove job of the same key: %v", err)
	}
	if err := e.Resume(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(first.ID), "config:a"); hj.State != HostDone {
		t.Errorf("after resume: %s %q", hj.State, hj.Error)
	}
}

// Every persisted event of a remove job, through a verification failure,
// a retry and a rollback, leaves every host accepting a key the user holds.
func TestRemoveInvariantAfterEveryEvent(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	h.setData("config:a", h.dupFile())
	events := 0
	check := func(ev Event) {
		events++
		h.onEvent(ev)
		h.net.with(func() {
			for id, s := range h.net.servers {
				if !s.accepts(h.oldFP()) {
					t.Errorf("event %d: host %s no longer accepts the held key:\n%s", events, id, s.data)
				}
			}
		})
	}
	h.net.onConnect = (&onlyKeys{}).hook(failVerifyOn("config:b"))
	e := h.engine()
	e.OnEvent = check
	job, err := e.StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	h.net.onConnect = nil
	if err := e.Retry(context.Background(), job.ID, []string{"config:b"}); err != nil {
		t.Fatal(err)
	}
	if err := e.RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if events < 10 {
		t.Errorf("only %d events", events)
	}
}

// A job file written by rossh 1.0 has no kind and loads as a rotation.
func TestLoadV1JobWithoutKindIsRotate(t *testing.T) {
	const v1 = `{
  "id": "20261208T060503Z-0a1b2c3d",
  "createdAt": "2026-12-08T06:05:03Z",
  "state": "awaiting_finalize",
  "oldKey": {
    "privatePath": "/home/u/.ssh/id_ed25519",
    "publicPath": "/home/u/.ssh/id_ed25519.pub",
    "fingerprint": "SHA256:oldoldoldoldoldoldoldoldoldoldoldoldoldoldo",
    "type": "ed25519"
  },
  "newType": "ed25519",
  "newBits": 0,
  "stagedPath": "/home/u/.ssh/id_ed25519.rossh-new",
  "newFingerprint": "SHA256:newnewnewnewnewnewnewnewnewnewnewnewnewnewn",
  "newAuthorizedLine": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop rossh 2026-12-08",
  "hosts": [
    {
      "hostId": "config:a",
      "alias": "a",
      "endpoint": "a.example.com:22:deploy",
      "state": "done",
      "backupPath": ".ssh/authorized_keys.rossh-20261208T060503Z",
      "oldLines": [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop"
      ],
      "oldLineIndex": 2,
      "newLine": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop rossh 2026-12-08",
      "error": "",
      "keptNewKey": false,
      "updatedAt": "2026-12-08T06:05:04Z"
    }
  ],
  "finalize": null,
  "revertedKeyDir": "",
  "reason": "Scheduled rotation",
  "reasonNote": ""
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "20261208T060503Z-0a1b2c3d.json"), []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &Store{Dir: dir}
	j, err := st.Load("20261208T060503Z-0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	if j.Kind != JobKindRotate || j.IsRemove() {
		t.Fatalf("kind %q, want %q", j.Kind, JobKindRotate)
	}
	if j.State != JobAwaitingFinalize || j.RemoveFingerprint != "" || len(j.Hosts) != 1 || j.Hosts[0].OldLineIndex != 2 || j.Hosts[0].OldLineIndexes != nil {
		t.Fatalf("job %+v", j)
	}
	list, err := st.List()
	if err != nil || len(list) != 1 || list[0].Kind != JobKindRotate {
		t.Fatalf("List: %v %+v", err, list)
	}

	// New rotations record their kind explicitly.
	h := newHarness(t, "config:a")
	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(h.store.Dir, job.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"kind": "rotate"`) {
		t.Errorf("new rotation job lacks its kind:\n%s", data)
	}
}

// A job of a kind this version does not know is never run or changed.
func TestUnknownJobKindIsRefused(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	j.Kind = "teleport"
	if err := h.store.Save(j); err != nil {
		t.Fatal(err)
	}
	e := h.engine()
	ctx := context.Background()
	for name, err := range map[string]error{
		"Resume":       e.Resume(ctx, job.ID),
		"Retry":        e.Retry(ctx, job.ID, []string{"config:a"}),
		"RollbackHost": e.RollbackHost(ctx, job.ID, "config:a"),
		"RevertJob":    e.RevertJob(ctx, job.ID),
		"Finalize":     e.Finalize(ctx, job.ID, true),
	} {
		if err == nil || !strings.Contains(err.Error(), "teleport") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := h.data("config:a"); countFP(got, lineFP(t, h.other1)) != 0 {
		t.Errorf("file changed:\n%s", got)
	}
}

// A host still removing from an earlier run (whose write may be pending)
// stays in progress when a guard refuses on a retry: it is never reported
// as skipped (unchanged).
func TestRemoveGuardOnRemovingHostKeepsItInProgress(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].NoAuthedSigner = true })
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	h.setHostState(job, "config:a", HostRemoving)
	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, h.loadJob(job.ID), "config:a")
	if hj.State != HostRemoving || !strings.Contains(hj.Error, "no usable local key") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if h.server("config:a").writeCalls != 0 {
		t.Error("written")
	}
}

// holdFirstRead makes the first read of the server's file wait until
// release is closed (or wait passes), and closes firstRead when it happens.
// Without per-server locking, a second job then edits the file in between
// the first job's read and its write.
func holdFirstRead(s *fakeServer, wait time.Duration) (firstRead, release chan struct{}) {
	firstRead, release = make(chan struct{}), make(chan struct{})
	s.OnRead = func(n int) {
		if n != 1 {
			return
		}
		close(firstRead)
		select {
		case <-release:
		case <-time.After(wait):
		}
	}
	return firstRead, release
}

// onHostDone returns an event handler that runs the harness checks and
// closes ch once host id of the job is done.
func (h *harness) onHostDone(id string, ch chan struct{}) func(Event) {
	var once sync.Once
	return func(ev Event) {
		h.onEvent(ev)
		for _, hj := range ev.Job.Hosts {
			if hj.HostID == id && hj.State == HostDone {
				once.Do(func() { close(ch) })
			}
		}
	}
}

// Two remove jobs, from two engines (the app builds one per operation), on
// the same server at the same time: neither may undo the other's removal,
// and no key a job reports done may still be in the file.
func TestConcurrentRemoveJobsOnOneServer(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	r1, r2 := lineFP(t, h.other1), lineFP(t, h.other2)
	var firstRead, release chan struct{}
	h.net.with(func() { firstRead, release = holdFirstRead(h.net.servers["config:a"], time.Second) })

	e1, e2 := h.engine(), h.engine()
	e2.OnEvent = h.onHostDone("config:a", release)
	e2.Now = func() time.Time { return testNow.Add(time.Second) } // its own backup name
	var j1, j2 *Job
	var err1, err2 error
	var wg sync.WaitGroup
	wg.Go(func() { j1, err1 = e1.StartRemove(context.Background(), h.removeRequest(r1)) })
	<-firstRead
	wg.Go(func() { j2, err2 = e2.StartRemove(context.Background(), h.removeRequest(r2)) })
	wg.Wait()
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	got := h.data("config:a")
	for _, c := range []struct {
		job *Job
		fp  string
	}{{j1, r1}, {j2, r2}} {
		hj := hostJob(t, c.job, "config:a")
		if hj.State == HostDone && countFP(got, c.fp) != 0 {
			t.Errorf("job %s reports done, but its key is still in the file:\n%s", c.job.ID, got)
		}
		if hj.State != HostDone {
			t.Errorf("job %s: %s %q; serialised jobs should both finish", c.job.ID, hj.State, hj.Error)
		}
	}
	if want := "# managed by hand\n" + h.oldLine + "\n\n"; got != want {
		t.Errorf("file =\n%q\nwant\n%q", got, want)
	}
}

// A remove job and a rotation on the same server at the same time: the
// removal must not drop the rotation's new key (after Finalize it would be
// the only local key), and both reported outcomes must match the file.
func TestConcurrentRemoveAndRotationOnOneServer(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	target := lineFP(t, h.other1)
	var firstRead, release chan struct{}
	h.net.with(func() { firstRead, release = holdFirstRead(h.net.servers["config:a"], time.Second) })

	eRemove, eRotate := h.engine(), h.engine()
	eRotate.OnEvent = h.onHostDone("config:a", release)
	eRotate.Now = func() time.Time { return testNow.Add(time.Second) } // its own backup name
	var rem, rot *Job
	var errRem, errRot error
	var wg sync.WaitGroup
	wg.Go(func() { rem, errRem = eRemove.StartRemove(context.Background(), h.removeRequest(target)) })
	<-firstRead
	wg.Go(func() { rot, errRot = eRotate.Start(context.Background(), h.request()) })
	wg.Wait()
	if errRem != nil || errRot != nil {
		t.Fatal(errRem, errRot)
	}
	got := h.data("config:a")
	hr, ho := hostJob(t, rem, "config:a"), hostJob(t, rot, "config:a")
	if hr.State == HostDone && countFP(got, target) != 0 {
		t.Errorf("the remove job reports done, but the key is still in the file:\n%s", got)
	}
	if ho.State == HostDone && (countFP(got, rot.NewFingerprint) != 1 || countFP(got, h.oldFP()) != 0) {
		t.Errorf("the rotation reports done, but the file does not hold exactly its new key:\n%s", got)
	}
	if hr.State != HostDone || ho.State != HostDone {
		t.Errorf("remove %s %q, rotation %s %q; serialised jobs should both finish", hr.State, hr.Error, ho.State, ho.Error)
	}
}

// The file changes after the verification (another tool puts the key back):
// the host is partial, never done, and stays retryable.
func TestRemoveKeyBackAfterVerifyIsPartial(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	target := lineFP(t, h.other1)
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.OnVerified = func(n int) {
			if n == 1 {
				h.net.with(func() { s.data = append(s.data, []byte(h.other1+" put back by a config tool\n")...) })
			}
		}
	})
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(target))
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostPartial || !strings.Contains(hj.Error, "still present") || !strings.Contains(hj.Error, "changed concurrently") {
		t.Fatalf("state %s error %q, want partial", hj.State, hj.Error)
	}
	if err := h.engine().Retry(context.Background(), job.ID, []string{"config:a"}); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error != "" {
		t.Fatalf("after retry: %s %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); countFP(got, target) != 0 {
		t.Errorf("key still present after retry:\n%s", got)
	}
}

// Resume of a host that is removing, whose key is already gone, when access
// can no longer be proven: the lines go back and the host fails.
func TestRemoveResumeWithoutProofPutsLinesBack(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	orig := h.data("config:a")
	job, err := h.engine().StartRemove(context.Background(), h.removeRequest(lineFP(t, h.other1)))
	if err != nil {
		t.Fatal(err)
	}
	if countFP(h.data("config:a"), lineFP(t, h.other1)) != 0 {
		t.Fatal("not removed")
	}
	h.setHostState(job, "config:a", HostRemoving) // as if interrupted before verifying
	h.net.with(func() { h.net.servers["config:a"].NoAuthedSigner = true })
	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, h.loadJob(job.ID), "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "no usable local key") || !strings.Contains(hj.Error, "put back") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != orig {
		t.Errorf("file =\n%q\nwant\n%q", got, orig)
	}
	if n := h.server("config:a").onlyConnects; n != 1 {
		t.Errorf("%d verification logins; resume must not verify without proof", n)
	}
}

// The endpoint lock is shared by all engines, is released on every path
// (including a panic), can be given up while waiting, and does not block
// other endpoints.
func TestHostLockReleasedOnEveryPath(t *testing.T) {
	e1, e2 := &Engine{}, &Engine{}
	h := HostJob{HostID: "config:lock", Endpoint: "lock.example.com:22:deploy"}
	other := HostJob{HostID: "config:other", Endpoint: "other.example.com:22:deploy"}

	func() {
		defer func() { recover() }()
		unlock, err := e1.lockHost(context.Background(), h)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		panic("step panicked")
	}()
	unlock, err := e2.lockHost(context.Background(), h)
	if err != nil {
		t.Fatalf("lock not released after a panic: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e1.lockHost(ctx, h); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting for a held lock: %v, want the context's error", err)
	}
	u2, err := e1.lockHost(context.Background(), other)
	if err != nil {
		t.Fatalf("another endpoint was blocked: %v", err)
	}
	u2()
	unlock()
	unlock() // harmless
	u3, err := e1.lockHost(context.Background(), h)
	if err != nil {
		t.Fatalf("lock not released after a cancelled waiter: %v", err)
	}
	u3()
}
