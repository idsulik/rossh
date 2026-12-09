package rotation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshclient"
)

// A key the fault hooks rejected must not count as accepted: neither for
// the invariant nor for default-mode logins.
func TestFakeFaultRejectedKeyIsNotAccepted(t *testing.T) {
	_, line, pub, err := keys.Generate(keys.KeyEd25519, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	signer := mustSigner(t)
	n := newFakeNet(pub, signer.PublicKey())
	n.invariant = nil // this test checks the fake itself
	s := n.add("h", string(line)+authLine(signer.PublicKey()))
	n.with(func() { s.FailVerify = true })

	if _, err := n.Connect(context.Background(), "h", sshclient.AuthMode{Only: signer}); err == nil {
		t.Fatal("verification should be rejected")
	}
	n.with(func() {
		if !s.invariantHolds(n.held[:1]) {
			t.Error("the other key is still accepted")
		}
		if s.invariantHolds(n.held[1:]) {
			t.Error("a fault-rejected key counts as accepted")
		}
	})
	n.held = n.held[1:]
	if _, err := n.Connect(context.Background(), "h", sshclient.AuthMode{}); err == nil {
		t.Error("default-mode login succeeded with a fault-rejected key")
	}

	// Once the key logs in again it counts again.
	n.with(func() { s.FailVerify = false })
	if _, err := n.Connect(context.Background(), "h", sshclient.AuthMode{Only: signer}); err != nil {
		t.Fatal(err)
	}
	n.with(func() {
		if !s.invariantHolds(n.held) {
			t.Error("a key that logs in again is not accepted")
		}
	})
}

// (c) A failed write followed by a re-read that finds a symlink or no file
// proves nothing: the host is never reported done (or failed).
func TestRereadOfSymlinkOrMissingFileIsNotConclusive(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writeN int // the failing write: 1 add, 2 removal
		bad    func(s *fakeServer)
	}{
		{"removal/symlink", 2, func(s *fakeServer) { s.symlink = true }},
		{"removal/missing", 2, func(s *fakeServer) { s.missing = true }},
		{"add/symlink", 1, func(s *fakeServer) { s.symlink = true }},
		{"add/missing", 1, func(s *fakeServer) { s.missing = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "config:a")
			h.net.with(func() {
				s := h.net.servers["config:a"]
				s.FailWriteN = tc.writeN
				s.OnFailedWrite = func(int) { h.net.with(func() { tc.bad(s) }) }
			})
			// The file vanishing is someone else's doing; the invariant
			// cannot hold then, so only the host record is checked.
			h.net.noInvariant = true
			e := h.engine()
			e.OnEvent = nil
			job, err := e.Start(context.Background(), h.request())
			if err != nil {
				t.Fatal(err)
			}
			hj := hostJob(t, job, "config:a")
			switch {
			case hj.State == HostDone:
				t.Fatalf("state done after an inconclusive re-read")
			case hj.State == HostFailed && tc.writeN == 1:
				// "Nothing changed" cannot be confirmed.
				t.Fatalf("state failed (%q) after an inconclusive re-read", hj.Error)
			case hj.State == HostFailed && countFP(h.data("config:a"), h.oldFP()) == 0:
				// Failed must mean the old key works.
				t.Fatalf("state failed (%q) but the old key is not in the file", hj.Error)
			}
			if hj.Error == "" {
				t.Fatalf("state %s without an error", hj.State)
			}
		})
	}
}

func mustSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, _, _, err := keys.Generate(keys.KeyEd25519, 0, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func authLine(pub ssh.PublicKey) string { return string(ssh.MarshalAuthorizedKey(pub)) }

// (a, fix round 2) A timed-out write may still land later. The engine waits
// (bounded) for its real outcome; only when that cannot be learned does it
// leave the host in progress with an error, and never call it failed.
func TestTimedOutAddWaitsForItsOutcome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		unknown bool
	}{
		{"outcome learned", false},
		{"outcome unknown", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "config:a")
			h.net.with(func() {
				s := h.net.servers["config:a"]
				s.LateWriteN, s.LateDelay, s.LateUnknown = 1, 300*time.Millisecond, tc.unknown
			})
			e := h.engine()
			e.HostTimeout = 150 * time.Millisecond

			job, err := e.Start(context.Background(), h.request())
			if err != nil {
				t.Fatal(err)
			}
			h.net.late.Wait()
			if countFP(h.data("config:a"), job.NewFingerprint) != 1 {
				t.Fatalf("late write did not land:\n%s", h.data("config:a"))
			}
			hj := hostJob(t, job, "config:a")
			if !tc.unknown {
				if hj.State != HostDone {
					t.Fatalf("state %s %q, want done once the late write is known to have landed", hj.State, hj.Error)
				}
				return
			}
			if hj.State == HostFailed || !hj.State.inProgress() || hj.Error == "" {
				t.Fatalf("state %s error %q; want an in-progress state with an error, never failed", hj.State, hj.Error)
			}
			if err := h.engine().Resume(context.Background(), job.ID); err != nil {
				t.Fatal(err)
			}
			if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone {
				t.Fatalf("after resume: %s %q", hj.State, hj.Error)
			}
			if got := h.data("config:a"); countFP(got, job.NewFingerprint) != 1 || countFP(got, h.oldFP()) != 0 {
				t.Fatalf("file after resume:\n%s", got)
			}
		})
	}
}

// (a, fix round 2) Restoring the old key times out on the edit session. If
// the restore is learned to have landed, nothing more is needed; if not,
// the edit session is closed before a fresh session looks at the file.
func TestTimedOutRestore(t *testing.T) {
	for _, tc := range []struct {
		name         string
		unknown      bool
		wantDefaults int
	}{
		{"outcome learned", false, 1},
		{"outcome unknown", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "config:a")
			editOpenAtFallback := -1
			defaults := 0
			h.net.onConnect = func(_ string, mode sshclient.AuthMode) error {
				if mode.Only != nil {
					return nil
				}
				defaults++
				if defaults == 2 {
					h.net.with(func() { editOpenAtFallback = h.net.openEdit })
				}
				return nil
			}
			// Writes: 1 add, 2 removal, 3 restore (times out).
			h.net.with(func() {
				s := h.net.servers["config:a"]
				s.FailVerifyN = 2
				s.LateWriteN, s.LateUnknown = 3, tc.unknown
				if !tc.unknown {
					s.LateDelay = 300 * time.Millisecond
				}
			})
			e := h.engine()
			e.HostTimeout = 150 * time.Millisecond

			job, err := e.Start(context.Background(), h.request())
			if err != nil {
				t.Fatal(err)
			}
			h.net.late.Wait()
			if defaults != tc.wantDefaults {
				t.Fatalf("%d default logins, want %d", defaults, tc.wantDefaults)
			}
			if tc.unknown && editOpenAtFallback != 0 {
				t.Fatalf("%d edit sessions open when the fallback connected; the timed-out session must be closed first", editOpenAtFallback)
			}
			hj := hostJob(t, job, "config:a")
			if hj.State != HostFailed || !strings.Contains(hj.Error, "restored") {
				t.Fatalf("state %s error %q", hj.State, hj.Error)
			}
			if countFP(h.data("config:a"), h.oldFP()) != 1 {
				t.Fatalf("old key not restored:\n%s", h.data("config:a"))
			}
		})
	}
}

// (fix rounds 1 and 2) The removal of the old key times out and the final
// verification fails. Within the bounded wait the engine learns the removal
// landed, so the still-open edit session restores the old key: the claim
// "restored" is true.
func TestInFlightRemovalLearnedThenFailedVerifyRestores(t *testing.T) {
	h := newHarness(t, "config:a")
	only, defaults := 0, 0
	h.net.onConnect = func(_ string, mode sshclient.AuthMode) error {
		if mode.Only == nil {
			defaults++
			return nil
		}
		if only++; only == 2 {
			return errors.New("fake: connection reset during verification")
		}
		return nil
	}
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.LateWriteN, s.LateDelay = 2, 300*time.Millisecond
	})
	e := h.engine()
	e.HostTimeout = 150 * time.Millisecond

	job, err := e.Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	h.net.late.Wait()
	hj := hostJob(t, job, "config:a")
	if d := h.data("config:a"); countFP(d, h.oldFP()) != 1 {
		t.Fatalf("state %s %q, but the old key is not in the file:\n%s", hj.State, hj.Error, d)
	}
	if hj.State != HostFailed || !strings.Contains(hj.Error, "restored") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if defaults != 1 {
		t.Fatalf("%d default logins, want 1 (the edit session restored)", defaults)
	}
}

// (fix round 2) The removal's outcome is never learned (the connection is
// lost before the server answers) and it lands late, after rossh has put
// the old key back. No read can prove the old key is back, so the host is
// never reported restored: it is left unproven (new_added with an error)
// and blocks deleting the archive. With a working new key the user is not
// locked out; with a broken one (the reviewer's reproduction) the late
// removal locks the host whatever rossh does, so the fake invariant is off
// there and only the record is checked.
func TestInFlightRemovalUnknownIsNeverReportedRestored(t *testing.T) {
	for _, tc := range []struct {
		name   string
		broken bool
	}{
		{"new key works", false},
		{"new key broken", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "config:a")
			only := 0
			h.net.onConnect = func(_ string, mode sshclient.AuthMode) error {
				if mode.Only != nil && !tc.broken {
					if only++; only == 2 {
						return errors.New("fake: connection reset during verification")
					}
				}
				return nil
			}
			h.net.with(func() {
				s := h.net.servers["config:a"]
				s.LateWriteN, s.LateDelay, s.LateUnknown = 2, time.Second, true
				if tc.broken {
					s.FailVerifyN = 2
				}
			})
			e := h.engine()
			e.HostTimeout = 150 * time.Millisecond
			if tc.broken {
				h.net.noInvariant = true
				e.OnEvent = nil
			}

			job, err := e.Start(context.Background(), h.request())
			if err != nil {
				t.Fatal(err)
			}
			h.net.late.Wait()
			hj := hostJob(t, job, "config:a")
			if hj.State != HostNewAdded || !strings.Contains(hj.Error, "cannot confirm") || strings.Contains(hj.Error, "was restored") {
				t.Fatalf("state %s error %q; want new_added saying the old key cannot be confirmed", hj.State, hj.Error)
			}
			if countFP(h.data("config:a"), h.oldFP()) != 0 {
				t.Fatalf("the late removal should have landed:\n%s", h.data("config:a"))
			}
			if err := h.engine().Finalize(context.Background(), job.ID, true); err != nil {
				t.Fatal(err)
			}
			if err := h.engine().DeleteArchivedKey(job.ID); err == nil {
				t.Fatal("DeleteArchivedKey succeeded for a host whose new key is not proven")
			}
			if !tc.broken {
				h.assertJobInvariant(job.ID, "after the refused delete")
			}
		})
	}
}

// (fix round 2) The reviewer's reproduction: the new key passes the first
// verification, the removal write fails, the server drops and the new key
// turns out to be refused; neither restore attempt gets through. The host
// must not read as having a proven new key, so RollbackHost does not keep
// the new key without logging in with it, and the archive (the only key the
// host accepts) cannot be deleted.
func TestFailedFinalVerifyWithoutRestoreBlocksArchiveDelete(t *testing.T) {
	h := newHarness(t, "config:a")
	var newFP string
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.FailWriteN = 2
		s.OnFailedWrite = func(int) {
			h.net.with(func() {
				s.goOffline()
				s.Reject = map[string]bool{newFP: true}
			})
		}
	})
	e := h.engine()
	e.HostTimeout = 150 * time.Millisecond
	e.OnEvent = func(ev Event) {
		newFP = ev.Job.NewFingerprint
		h.onEvent(ev)
	}
	job, err := e.Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostNewAdded || hj.Error == "" {
		t.Fatalf("state %s %q; want new_added with an error", hj.State, hj.Error)
	}
	d := h.data("config:a")
	if countFP(d, h.oldFP()) != 1 || countFP(d, job.NewFingerprint) != 1 {
		t.Fatalf("file:\n%s", d)
	}

	h.net.with(func() { h.net.servers["config:a"].offline = false })
	if err := h.engine().Finalize(context.Background(), job.ID, false); !errors.Is(err, ErrNotAllHostsDone) {
		t.Fatalf("unforced finalize: %v", err)
	}
	if err := h.engine().Finalize(context.Background(), job.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := h.engine().DeleteArchivedKey(job.ID); err == nil {
		t.Fatal("DeleteArchivedKey succeeded before the rollback")
	}
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	a := hostJob(t, h.loadJob(job.ID), "config:a")
	if a.State != HostRolledBack || a.KeptNewKey {
		t.Fatalf("after rollback: %+v", a)
	}
	if err := h.engine().DeleteArchivedKey(job.ID); err == nil {
		t.Fatal("DeleteArchivedKey succeeded after the rollback")
	}
	h.assertJobInvariant(job.ID, "after the refused delete")
}
