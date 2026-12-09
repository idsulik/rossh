package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

func TestRollbackBeforeFinalizeRestoresOriginalBytes(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	orig := h.defaultFile()
	job := h.start(h.engine())
	afterB := h.data("config:b")

	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:a"); got != orig {
		t.Fatalf("file =\n%q\nwant\n%q", got, orig)
	}
	if got := h.data("config:b"); got != afterB {
		t.Error("another host was touched")
	}
	j := h.loadJob(job.ID)
	if a := hostJob(t, j, "config:a"); a.State != HostRolledBack || a.Error != "" || a.KeptNewKey {
		t.Fatalf("a: %+v", a)
	}
	if j.State != JobAwaitingFinalize {
		t.Fatalf("job state %s", j.State)
	}
	// Rolling back twice is refused; the job can be finalised, but a
	// rolled-back host needs force.
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err == nil {
		t.Error("second rollback succeeded")
	}
	if err := h.engine().Finalize(context.Background(), job.ID, false); !errors.Is(err, ErrNotAllHostsDone) {
		t.Fatalf("finalize with a rolled-back host: got %v, want ErrNotAllHostsDone", err)
	}
	if err := h.engine().Finalize(context.Background(), job.ID, true); err != nil {
		t.Fatalf("forced finalize with a rolled-back host: %v", err)
	}
	h.assertJobInvariant(job.ID, "after finalize")
}

// The old key must be proven to log in on its own before the new key is
// removed.
func TestRollbackVerifiesOldKeyBeforeRemovingNew(t *testing.T) {
	h := newHarness(t, "config:a")
	job := h.start(h.engine())
	newFP := job.NewFingerprint

	var log []string
	h.net.onConnect = func(_ string, mode sshclient.AuthMode) error {
		if mode.Only != nil {
			log = append(log, "only:"+map[bool]string{true: "old", false: "other"}[ssh.FingerprintSHA256(mode.Only.PublicKey()) == h.oldFP()])
		}
		return nil
	}
	h.net.with(func() {
		h.net.servers["config:a"].OnWrite = func(int) {
			d := h.data("config:a")
			log = append(log, fmt.Sprintf("write old=%d new=%d", countFP(d, h.oldFP()), countFP(d, newFP)))
		}
	})
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	want := []string{"write old=1 new=1", "only:old", "write old=1 new=0"}
	if !slices.Equal(log, want) {
		t.Fatalf("sequence %q, want %q", log, want)
	}
}

func TestRollbackKeepsNewKeyWhenOldKeyDoesNotLogIn(t *testing.T) {
	h := newHarness(t, "config:a")
	job := h.start(h.engine())
	h.net.with(func() { h.net.servers["config:a"].FailVerify = true })

	err := h.engine().RollbackHost(context.Background(), job.ID, "config:a")
	if err == nil {
		t.Fatal("rollback succeeded although the old key does not log in")
	}
	d := h.data("config:a")
	if countFP(d, job.NewFingerprint) != 1 || countFP(d, h.oldFP()) != 1 {
		t.Fatalf("file:\n%s", d)
	}
	a := hostJob(t, h.loadJob(job.ID), "config:a")
	if a.State != HostDone || !strings.Contains(a.Error, "new key was kept") {
		t.Fatalf("a: %+v", a)
	}
}

func TestRollbackAfterFinalizeKeepsBothKeys(t *testing.T) {
	h := newHarness(t, "config:a")
	orig := h.defaultFile()
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	newLine := hostJob(t, job, "config:a").NewLine
	// The old key is only in the archive now; the engine must offer it.
	h.net.held = nil

	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(orig, h.oldLine+"\n", h.oldLine+"\n"+newLine+"\n", 1)
	if got := h.data("config:a"); got != want {
		t.Fatalf("file =\n%q\nwant\n%q", got, want)
	}
	j := h.loadJob(job.ID)
	if a := hostJob(t, j, "config:a"); a.State != HostRolledBack || !a.KeptNewKey || a.Error != "" {
		t.Fatalf("a: %+v", a)
	}
	if j.State != JobFinalized {
		t.Fatalf("job state %s", j.State)
	}
	assertKeyFP(t, h.keyPath, job.NewFingerprint)
	h.assertJobInvariant(job.ID, "after rollback")
}

func TestRollbackIsSurgical(t *testing.T) {
	h := newHarness(t, "config:a")
	orig := h.defaultFile()
	job := h.start(h.engine())
	later := otherKeyLine(t, "added later")
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.data = append(s.data, []byte(later+"\n")...)
	})

	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if got, want := h.data("config:a"), orig+later+"\n"; got != want {
		t.Fatalf("file =\n%q\nwant\n%q", got, want)
	}
}

func TestRevertJobRestoresEverything(t *testing.T) {
	c := newRevertScenario(t, keys.KeyRSA, "id_rsa")
	e := c.h.engine()
	if err := e.Finalize(context.Background(), c.job.ID, false); !errors.Is(err, ErrNotAllHostsDone) {
		t.Fatalf("got %v, want ErrNotAllHostsDone", err)
	}
	if err := e.Finalize(context.Background(), c.job.ID, true); err != nil {
		t.Fatal(err)
	}
	c.assertFinalized(t)
	if err := e.RevertJob(context.Background(), c.job.ID); err != nil {
		t.Fatal(err)
	}
	c.assertReverted(t)
	// The record holds paths, fingerprints and public lines only.
	raw := readFile(t, filepath.Join(c.h.store.Dir, c.job.ID+".json"))
	for _, secret := range []string{"PRIVATE KEY", strings.TrimSpace(string(c.h.oldPriv))} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("job file contains %.20q", secret)
		}
	}
	// The keyring forgot the new key under the old path.
	if s, err := e.Keyring.Signer(context.Background(), c.h.keyPath); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != c.h.oldFP() {
		t.Errorf("keyring signer for the old path: %v", err)
	}
	if err := e.RevertJob(context.Background(), c.job.ID); err == nil {
		t.Error("second revert succeeded")
	}
}

func TestRevertBeforeFinalizeMovesStagedKeyAway(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	h.net.with(func() { h.net.servers["config:b"].FailVerify = true })
	orig := h.defaultFile()
	job := h.start(h.engine())
	h.net.with(func() { h.net.servers["config:b"].FailVerify = false })

	if err := h.engine().RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"config:a", "config:b"} {
		if got := h.data(id); got != orig {
			t.Errorf("%s =\n%q\nwant\n%q", id, got, orig)
		}
	}
	if !bytes.Equal(readFile(t, h.keyPath), h.oldPriv) {
		t.Error("live key changed")
	}
	assertMissing(t, job.StagedPath, job.StagedPath+".pub")
	j := h.loadJob(job.ID)
	if j.State != JobReverted || j.RevertedKeyDir == "" {
		t.Fatalf("job %s, reverted key dir %q", j.State, j.RevertedKeyDir)
	}
	if fps := keysIn(t, j.RevertedKeyDir); !fps[job.NewFingerprint] {
		t.Errorf("the new key is not in %s", j.RevertedKeyDir)
	}
	// The key can be rotated again.
	if _, err := h.engine().Start(context.Background(), h.request("config:a")); err != nil {
		t.Fatalf("new rotation after revert: %v", err)
	}
}

// errCrash simulates the process dying between two steps.
var errCrash = errors.New("simulated crash")

// TestInvariantDuringFinalizeAndRevert stops Finalize and RevertJob after
// every local step, as a crash would, and checks at every step that every
// host accepts a key that exists on disk. A new engine (a new process, with
// an empty keyring) then completes the operation from the job record.
func TestInvariantDuringFinalizeAndRevert(t *testing.T) {
	for _, sc := range []struct {
		name string
		typ  keys.KeyType
		file string
	}{
		{"type change", keys.KeyECDSA, "id_ecdsa"},
		{"in place", keys.KeyEd25519, "id_ed25519"},
	} {
		t.Run(sc.name, func(t *testing.T) { testInvariantDuringFinalizeAndRevert(t, sc.typ, sc.file) })
	}
}

func testInvariantDuringFinalizeAndRevert(t *testing.T, typ keys.KeyType, file string) {
	steps := func(op func(c *revertScenario, e *Engine) error, prep func(c *revertScenario)) []string {
		c := newRevertScenario(t, typ, file)
		if prep != nil {
			prep(c)
		}
		e := c.h.engine()
		var names []string
		e.hook = func(step string) error {
			names = append(names, step)
			return nil
		}
		if err := op(c, e); err != nil {
			t.Fatal(err)
		}
		return names
	}
	finalize := func(c *revertScenario, e *Engine) error {
		return e.Finalize(context.Background(), c.job.ID, true)
	}
	revert := func(c *revertScenario, e *Engine) error {
		return e.RevertJob(context.Background(), c.job.ID)
	}
	finalized := func(c *revertScenario) {
		if err := c.h.engine().Finalize(context.Background(), c.job.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	// crashAt runs op with a hook that checks the invariant and fails at
	// step k.
	crashAt := func(t *testing.T, c *revertScenario, op func(*revertScenario, *Engine) error, k int) {
		t.Helper()
		e := c.h.engine()
		n := 0
		e.hook = func(step string) error {
			c.h.assertJobInvariant(c.job.ID, "after step "+step)
			n++
			if n-1 == k {
				return errCrash
			}
			return nil
		}
		if err := op(c, e); !errors.Is(err, errCrash) {
			t.Fatalf("got %v, want the simulated crash", err)
		}
	}
	checking := func(c *revertScenario) *Engine {
		e := c.h.engine()
		e.hook = func(step string) error {
			c.h.assertJobInvariant(c.job.ID, "after step "+step)
			return nil
		}
		return e
	}

	fsteps := steps(finalize, nil)
	if len(fsteps) < 6 {
		t.Fatalf("finalize steps %q", fsteps)
	}
	for k, step := range fsteps {
		t.Run("finalize/crash after "+step, func(t *testing.T) {
			c := newRevertScenario(t, typ, file)
			crashAt(t, c, finalize, k)
			if err := c.h.engine().Retry(context.Background(), c.job.ID, []string{"config:a"}); err == nil {
				t.Error("Retry succeeded during an unfinished finalisation")
			}
			if err := c.h.engine().RollbackHost(context.Background(), c.job.ID, "config:a"); err == nil {
				t.Error("RollbackHost succeeded during an unfinished finalisation")
			}
			if err := finalize(c, checking(c)); err != nil {
				t.Fatalf("finishing after the crash: %v", err)
			}
			c.assertFinalized(t)
		})
		t.Run("finalize/crash after "+step+"/then revert", func(t *testing.T) {
			c := newRevertScenario(t, typ, file)
			crashAt(t, c, finalize, k)
			if err := revert(c, checking(c)); err != nil {
				t.Fatalf("reverting after the crash: %v", err)
			}
			c.assertReverted(t)
		})
	}

	rsteps := steps(revert, finalized)
	if len(rsteps) < 6 {
		t.Fatalf("revert steps %q", rsteps)
	}
	for k, step := range rsteps {
		t.Run("revert/crash after "+step, func(t *testing.T) {
			c := newRevertScenario(t, typ, file)
			finalized(c)
			crashAt(t, c, revert, k)
			if err := revert(c, checking(c)); err != nil {
				t.Fatalf("finishing after the crash: %v", err)
			}
			c.assertReverted(t)
		})
	}
}

func TestCleanupBackupsRemovesOnlyBackups(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	job := h.start(h.engine())
	foreign := ".ssh/authorized_keys.rossh-20200101T000000Z"
	h.net.with(func() { h.net.servers["config:a"].backups[foreign] = []byte("older") })
	before := map[string]string{"config:a": h.data("config:a"), "config:b": h.data("config:b")}

	if err := h.engine().CleanupBackups(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	for _, id := range []string{"config:a", "config:b"} {
		bp := hostJob(t, job, id).BackupPath
		h.net.with(func() {
			s := h.net.servers[id]
			if _, ok := s.backups[bp]; ok {
				t.Errorf("%s: backup %s still there", id, bp)
			}
			if string(s.data) != before[id] {
				t.Errorf("%s: authorized_keys changed", id)
			}
		})
		if got := hostJob(t, j, id).BackupPath; got != "" {
			t.Errorf("%s: BackupPath %q after cleanup", id, got)
		}
	}
	h.net.with(func() {
		if _, ok := h.net.servers["config:a"].backups[foreign]; !ok {
			t.Error("a backup rossh did not make for this job was removed")
		}
	})

	// A backup that is already gone is not an error.
	j.Hosts[0].BackupPath = hostJob(t, job, "config:a").BackupPath
	if err := h.store.Save(j); err != nil {
		t.Fatal(err)
	}
	if err := h.engine().CleanupBackups(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	if got := h.loadJob(job.ID).Hosts[0].BackupPath; got != "" {
		t.Errorf("BackupPath %q", got)
	}
}

func TestDeleteArchivedKeyOverwritesThenRemoves(t *testing.T) {
	h := newHarness(t, "config:a")
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	archived := filepath.Join(h.archiveDir(), "id_ed25519")
	e := h.engine()
	overwritten := map[string]bool{}
	e.hook = func(step string) error {
		p, ok := strings.CutPrefix(step, "overwritten:")
		if !ok {
			return nil
		}
		got := readFile(t, p)
		orig := map[string][]byte{archived: h.oldPriv, archived + ".pub": h.oldPubF}[p]
		if len(got) != len(orig) || bytes.Equal(got, orig) {
			t.Errorf("%s was not overwritten in place", p)
		}
		if j := h.loadJob(job.ID); j.Finalize.ArchiveDir != "" {
			t.Error("the record still offers the archive while it is being destroyed")
		}
		overwritten[p] = true
		return nil
	}
	if err := e.DeleteArchivedKey(job.ID); err != nil {
		t.Fatal(err)
	}
	if !overwritten[archived] || !overwritten[archived+".pub"] {
		t.Errorf("overwritten %v", overwritten)
	}
	assertMissing(t, h.archiveDir())
	rec := h.loadJob(job.ID).Finalize
	if rec.ArchiveDir != "" || rec.DeletedArchiveDir != h.archiveDir() {
		t.Errorf("record %+v", rec)
	}
	assertKeyFP(t, h.keyPath, job.NewFingerprint)
	h.assertJobInvariant(job.ID, "after deleting the archive")

	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err == nil {
		t.Error("rollback succeeded without the archived key")
	}
	if err := h.engine().RevertJob(context.Background(), job.ID); err == nil {
		t.Error("revert succeeded without the archived key")
	}
	if err := h.engine().DeleteArchivedKey(job.ID); err == nil {
		t.Error("second delete succeeded")
	}
}

func TestDeleteArchivedKeyRefusedWhileHostsNeedOldKey(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	h.net.with(func() { h.net.servers["config:b"].FailVerify = true })
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, true); err != nil {
		t.Fatal(err)
	}
	err := h.engine().DeleteArchivedKey(job.ID)
	if err == nil || !strings.Contains(err.Error(), "config:b") {
		t.Fatalf("got %v, want a refusal naming config:b", err)
	}
	archived := filepath.Join(h.archiveDir(), "id_ed25519")
	if !bytes.Equal(readFile(t, archived), h.oldPriv) {
		t.Error("archived key changed")
	}
	if rec := h.loadJob(job.ID).Finalize; rec.ArchiveDir != h.archiveDir() {
		t.Errorf("record %+v", rec)
	}
	h.assertJobInvariant(job.ID, "after the refused delete")
}

// revertScenario is a finalisation with everything to undo: a key type
// change to a taken default name (so ssh_config is edited), the old key in
// the agent and a manual host that names it. Host c failed and is forced,
// so it accepts only the old key: the invariant needs the old key on disk
// at every step, and the done hosts need the new one.
type revertScenario struct {
	inPlace  bool // same key type: the new key replaces the old one in place
	h        *harness
	job      *Job
	cfg      string
	other    []byte
	manualID string
	orig     string
}

func newRevertScenario(t *testing.T, typ keys.KeyType, name string) *revertScenario {
	t.Helper()
	h := newKeyHarness(t, typ, name, "config:a", "config:b", "config:c")
	h.net.with(func() { h.net.servers["config:c"].FailVerify = true })
	c := &revertScenario{h: h, orig: h.defaultFile(), inPlace: typ == keys.KeyEd25519}
	if !c.inPlace {
		c.other = h.writeOtherKey("id_ed25519")
	}
	c.cfg = "Host a\n    HostName a.example.com\n    IdentityFile " + h.keyPath + "\n\nHost b\n    HostName b.example.com\n"
	h.writeConfig(c.cfg)
	raw, err := ssh.ParseRawPrivateKey(h.oldPriv)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.agent.Add(agentKey(raw)); err != nil {
		t.Fatal(err)
	}
	m, err := h.manual.Save(inventory.ManualHost{HostName: "m.example.com", IdentityFile: h.keyPath})
	if err != nil {
		t.Fatal(err)
	}
	c.manualID = m.ID
	c.job = h.start(h.engine())
	for _, hj := range c.job.Hosts {
		if want := map[bool]HostState{true: HostFailed, false: HostDone}[hj.HostID == "config:c"]; hj.State != want {
			t.Fatalf("%s: %s %q", hj.HostID, hj.State, hj.Error)
		}
	}
	h.net.with(func() { h.net.servers["config:c"].FailVerify = false })
	return c
}

func (c *revertScenario) live() string {
	if c.inPlace {
		return c.h.keyPath
	}
	return filepath.Join(c.h.sshDir, "id_ed25519_rossh_20261208")
}

func (c *revertScenario) agentFPs(t *testing.T) []string {
	t.Helper()
	list, err := c.h.agent.List()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range list {
		out = append(out, ssh.FingerprintSHA256(k))
	}
	return out
}

func (c *revertScenario) manualIdentity(t *testing.T) string {
	t.Helper()
	list, err := c.h.manual.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if m.ID == c.manualID {
			return m.IdentityFile
		}
	}
	t.Fatal("manual host missing")
	return ""
}

func (c *revertScenario) assertFinalized(t *testing.T) {
	t.Helper()
	h, job := c.h, c.job
	j := h.loadJob(job.ID)
	if j.State != JobFinalized || j.Finalize.LivePrivatePath != c.live() || !slices.Equal(j.Finalize.ForcedHosts, []string{"config:c"}) {
		t.Fatalf("job %s record %+v", j.State, j.Finalize)
	}
	assertKeyFP(t, c.live(), job.NewFingerprint)
	assertKeyFP(t, filepath.Join(h.archiveDir(), filepath.Base(h.keyPath)), h.oldFP())
	assertMissing(t, job.StagedPath, job.StagedPath+".pub")
	if c.inPlace {
		if got := string(readFile(t, h.cfgPath)); got != c.cfg {
			t.Errorf("config changed:\n%s", got)
		}
	} else {
		assertMissing(t, h.keyPath, h.keyPath+".pub")
		cfg, err := sshconfig.Load(h.cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		for _, alias := range []string{"a", "b"} {
			if got := cfg.Resolve(alias).IdentityFiles; !slices.Equal(got, []string{c.live()}) {
				t.Errorf("%s IdentityFiles = %v", alias, got)
			}
		}
	}
	if got := c.agentFPs(t); !slices.Equal(got, []string{job.NewFingerprint}) {
		t.Errorf("agent holds %v, want only the new key", got)
	}
	if got := c.manualIdentity(t); got != c.live() {
		t.Errorf("manual host identity %q", got)
	}
	if !c.inPlace && !bytes.Equal(readFile(t, filepath.Join(h.sshDir, "id_ed25519")), c.other) {
		t.Error("the existing id_ed25519 was touched")
	}
	h.assertJobInvariant(job.ID, "finalized")
}

func (c *revertScenario) assertReverted(t *testing.T) {
	t.Helper()
	h, job := c.h, c.job
	j := h.loadJob(job.ID)
	if j.State != JobReverted {
		t.Fatalf("job %s", j.State)
	}
	for _, hj := range j.Hosts {
		if hj.State != HostRolledBack || hj.Error != "" {
			t.Errorf("%s: %s %q", hj.HostID, hj.State, hj.Error)
		}
		if got := h.data(hj.HostID); got != c.orig {
			t.Errorf("%s =\n%q\nwant\n%q", hj.HostID, got, c.orig)
		}
	}
	if !bytes.Equal(readFile(t, h.keyPath), h.oldPriv) || !bytes.Equal(readFile(t, h.keyPath+".pub"), h.oldPubF) {
		t.Error("the old key pair is not back at its path")
	}
	assertMode(t, h.keyPath, 0o600)
	assertMissing(t, job.StagedPath, job.StagedPath+".pub")
	if !c.inPlace {
		assertMissing(t, c.live(), c.live()+".pub")
	}
	if got := string(readFile(t, h.cfgPath)); got != c.cfg {
		t.Errorf("config =\n%s\nwant\n%s", got, c.cfg)
	}
	if got := c.agentFPs(t); !slices.Equal(got, []string{h.oldFP()}) {
		t.Errorf("agent holds %v, want only the old key", got)
	}
	if got := c.manualIdentity(t); got != h.keyPath {
		t.Errorf("manual host identity %q", got)
	}
	if !c.inPlace && !bytes.Equal(readFile(t, filepath.Join(h.sshDir, "id_ed25519")), c.other) {
		t.Error("the existing id_ed25519 was touched")
	}
	if j.RevertedKeyDir == "" || !keysIn(t, j.RevertedKeyDir)[job.NewFingerprint] {
		t.Errorf("the new key is not kept in %q", j.RevertedKeyDir)
	}
	h.assertJobInvariant(job.ID, "reverted")
}

// keysIn returns the fingerprints of the private keys in dir.
func keysIn(t *testing.T, dir string) map[string]bool {
	t.Helper()
	fps := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, de := range entries {
		if fp, err := fileFingerprint(filepath.Join(dir, de.Name())); err == nil {
			fps[fp] = true
		}
	}
	return fps
}

func TestRevertJobInPlace(t *testing.T) {
	c := newRevertScenario(t, keys.KeyEd25519, "id_ed25519")
	e := c.h.engine()
	if err := e.Finalize(context.Background(), c.job.ID, true); err != nil {
		t.Fatal(err)
	}
	c.assertFinalized(t)
	if err := e.RevertJob(context.Background(), c.job.ID); err != nil {
		t.Fatal(err)
	}
	c.assertReverted(t)
}

// The local key is restored only once every host is rolled back: a host
// that still trusts only the new key must keep finding it at the live path.
func TestRevertStopsWhenAHostCannotBeRolledBack(t *testing.T) {
	c := newRevertScenario(t, keys.KeyRSA, "id_rsa")
	h := c.h
	if err := h.engine().Finalize(context.Background(), c.job.ID, true); err != nil {
		t.Fatal(err)
	}
	h.net.with(func() { h.net.servers["config:b"].offline = true })

	err := h.engine().RevertJob(context.Background(), c.job.ID)
	if err == nil || !strings.Contains(err.Error(), "config:b") {
		t.Fatalf("got %v, want an error naming config:b", err)
	}
	j := h.loadJob(c.job.ID)
	if j.State != JobFinalized {
		t.Fatalf("job %s", j.State)
	}
	if b := hostJob(t, j, "config:b"); b.State != HostDone || b.Error == "" {
		t.Errorf("b: %+v", b)
	}
	if a := hostJob(t, j, "config:a"); a.State != HostRolledBack {
		t.Errorf("a: %+v", a)
	}
	// Nothing local changed.
	assertKeyFP(t, c.live(), c.job.NewFingerprint)
	assertKeyFP(t, filepath.Join(h.archiveDir(), "id_rsa"), h.oldFP())
	if j.Finalize.ConfigReverted || j.RevertedKeyDir != "" {
		t.Errorf("record %+v, reverted dir %q", j.Finalize, j.RevertedKeyDir)
	}
	h.assertJobInvariant(c.job.ID, "after the failed revert")

	h.net.with(func() { h.net.servers["config:b"].offline = false })
	if err := h.engine().RevertJob(context.Background(), c.job.ID); err != nil {
		t.Fatal(err)
	}
	c.assertReverted(t)
}

// (fix round 1) After finalisation a rollback keeps the new key, but a host
// counts as trusting it only if the new key is in its file and proven:
// verified during the rotation, or logging in now. Otherwise the archive
// would be deletable while the host accepts only the old key.
func TestRollbackAfterFinalizeKeepsNewKeyOnlyIfItWorks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prep     func(h *harness, job *Job) // turns host b into the case
		wantKept bool
	}{
		{"forced failed host", func(h *harness, job *Job) {}, false},
		{"forced interrupted host, new key does not log in", func(h *harness, job *Job) {
			h.interruptWithNewKey(job, "config:b")
			h.net.with(func() { h.net.servers["config:b"].Reject = map[string]bool{job.NewFingerprint: true} })
		}, false},
		{"forced interrupted host, new key logs in", func(h *harness, job *Job) {
			h.interruptWithNewKey(job, "config:b")
		}, true},
		// A verified or partial record may hide a final verification that
		// failed later: the key is checked by logging in, not trusted.
		{"forced verified host, new key does not log in", func(h *harness, job *Job) {
			h.interruptWithNewKey(job, "config:b")
			h.setHostState(job, "config:b", HostVerified)
			h.net.with(func() { h.net.servers["config:b"].Reject = map[string]bool{job.NewFingerprint: true} })
		}, false},
		{"forced partial host, new key does not log in", func(h *harness, job *Job) {
			h.interruptWithNewKey(job, "config:b")
			h.setHostState(job, "config:b", HostPartial)
			h.net.with(func() { h.net.servers["config:b"].Reject = map[string]bool{job.NewFingerprint: true} })
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "config:a", "config:b")
			h.net.with(func() { h.net.servers["config:b"].FailVerify = true })
			job := h.start(h.engine())
			h.net.with(func() { h.net.servers["config:b"].FailVerify = false })
			if b := hostJob(t, job, "config:b"); b.State != HostFailed || b.NewLine == "" {
				t.Fatalf("b: %+v", b)
			}
			tc.prep(h, job)
			if err := h.engine().Finalize(context.Background(), job.ID, true); err != nil {
				t.Fatal(err)
			}
			if err := h.engine().RollbackHost(context.Background(), job.ID, "config:b"); err != nil {
				t.Fatal(err)
			}
			b := hostJob(t, h.loadJob(job.ID), "config:b")
			d := h.data("config:b")
			if b.State != HostRolledBack || b.KeptNewKey != tc.wantKept {
				t.Fatalf("b: %+v", b)
			}
			if got := countFP(d, job.NewFingerprint) > 0; got != tc.wantKept {
				t.Errorf("new key in the file: %v, want %v:\n%s", got, tc.wantKept, d)
			}
			if countFP(d, h.oldFP()) != 1 {
				t.Errorf("old key missing:\n%s", d)
			}
			err := h.engine().DeleteArchivedKey(job.ID)
			if tc.wantKept != (err == nil) {
				t.Fatalf("DeleteArchivedKey: %v (kept %v)", err, tc.wantKept)
			}
			h.assertJobInvariant(job.ID, "after rollback and delete")
		})
	}
}

// interruptWithNewKey makes host id look interrupted after the new key was
// added but before it was verified: the new line is back in its file and
// the record says new_added.
func (h *harness) interruptWithNewKey(job *Job, id string) {
	h.t.Helper()
	j := h.loadJob(job.ID)
	i := j.hostIndex(id)
	j.Hosts[i].State, j.Hosts[i].Error = HostNewAdded, "interrupted (context canceled); resume the job to continue"
	if err := h.store.Save(j); err != nil {
		h.t.Fatal(err)
	}
	newLine := j.Hosts[i].NewLine
	h.net.with(func() {
		s := h.net.servers[id]
		s.data = []byte(strings.Replace(string(s.data), h.oldLine+"\n", h.oldLine+"\n"+newLine+"\n", 1))
	})
}

// (fix round 2) A host unsupported because the old key was not found in
// ~/.ssh/authorized_keys may still accept the old key through a custom
// AuthorizedKeysFile, so it blocks deleting the archive.
func TestDeleteArchivedKeyRefusedWithOldKeyMissingHost(t *testing.T) {
	h := newHarness(t, "config:a", "config:f")
	other := mustSigner(t)
	h.net.held = append(h.net.held, other.PublicKey())
	h.net.with(func() { h.net.servers["config:f"].data = []byte(authLine(other.PublicKey())) })
	h.exempt = map[string]bool{"config:f": true}
	job := h.start(h.engine())
	if f := hostJob(t, job, "config:f"); f.State != HostUnsupported || f.Error != errOldKeyMissing.Error() {
		t.Fatalf("f: %+v", f)
	}
	// It does not need force to finish...
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	// ...but it keeps the archived key.
	err := h.engine().DeleteArchivedKey(job.ID)
	if err == nil || !strings.Contains(err.Error(), "config:f") {
		t.Fatalf("got %v, want a refusal naming config:f", err)
	}
	if !bytes.Equal(readFile(t, filepath.Join(h.archiveDir(), "id_ed25519")), h.oldPriv) {
		t.Error("archived key changed")
	}
}

// setHostState rewrites the stored state of host id.
func (h *harness) setHostState(job *Job, id string, state HostState) {
	h.t.Helper()
	j := h.loadJob(job.ID)
	j.Hosts[j.hostIndex(id)].State = state
	if err := h.store.Save(j); err != nil {
		h.t.Fatal(err)
	}
}
