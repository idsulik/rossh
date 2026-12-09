package rotation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshconfig"
)

const testTS = "20261208T060503Z"

// start runs a rotation of every host with e and returns the job.
func (h *harness) start(e *Engine) *Job {
	h.t.Helper()
	job, err := e.Start(context.Background(), h.request())
	if err != nil {
		h.t.Fatal(err)
	}
	return job
}

func (h *harness) writeConfig(content string) {
	h.t.Helper()
	if err := os.WriteFile(h.cfgPath, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) archiveDir() string { return filepath.Join(h.sshDir, "rossh-archive", testTS) }

// writeOtherKey creates an unrelated key pair at ~/.ssh/name and returns
// the private key bytes.
func (h *harness) writeOtherKey(name string) []byte {
	h.t.Helper()
	priv, line, _, err := keys.Generate(keys.KeyEd25519, 0, "other", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	p := filepath.Join(h.sshDir, name)
	if err := os.WriteFile(p, priv, 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p+".pub", line, 0o600); err != nil {
		h.t.Fatal(err)
	}
	return priv
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertMissing(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists (err %v)", p, err)
		}
	}
}

func assertMode(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Errorf("%s mode %v, want %v", p, fi.Mode().Perm(), want)
	}
}

func assertKeyFP(t *testing.T, p, want string) {
	t.Helper()
	got, err := fileFingerprint(p)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	if got != want {
		t.Errorf("%s holds %s, want %s", p, got, want)
	}
}

// configBackups lists the rossh backups of the config file.
func (h *harness) configBackups() []string {
	h.t.Helper()
	m, err := filepath.Glob(h.cfgPath + ".rossh-*")
	if err != nil {
		h.t.Fatal(err)
	}
	return m
}

func TestFinalizeSameTypeInPlace(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	cfg := "Host a\n    HostName a.example.com\n"
	h.writeConfig(cfg)
	e := h.engine()
	job := h.start(e)
	stagedPub := readFile(t, job.StagedPath+".pub")

	if err := e.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	h.assertJobInvariant(job.ID, "after finalize")

	j := h.loadJob(job.ID)
	if j.State != JobFinalized || j.Finalize == nil {
		t.Fatalf("state %s, record %+v", j.State, j.Finalize)
	}
	rec := j.Finalize
	if rec.LivePrivatePath != h.keyPath || rec.ArchiveDir != h.archiveDir() || rec.Forced || len(rec.ForcedHosts) != 0 {
		t.Errorf("record %+v", rec)
	}
	// The live path holds the new key, the archive the old one.
	assertKeyFP(t, h.keyPath, job.NewFingerprint)
	if got := readFile(t, h.keyPath+".pub"); !bytes.Equal(got, stagedPub) {
		t.Errorf("live .pub = %q, want %q", got, stagedPub)
	}
	archived := filepath.Join(h.archiveDir(), "id_ed25519")
	if !bytes.Equal(readFile(t, archived), h.oldPriv) || !bytes.Equal(readFile(t, archived+".pub"), h.oldPubF) {
		t.Error("archive does not hold the old key pair")
	}
	assertMode(t, h.archiveDir(), 0o700)
	assertMode(t, filepath.Dir(h.archiveDir()), 0o700)
	for _, p := range []string{archived, archived + ".pub", h.keyPath, h.keyPath + ".pub"} {
		assertMode(t, p, 0o600)
	}
	assertMissing(t, job.StagedPath, job.StagedPath+".pub")

	// The config is untouched.
	if got := string(readFile(t, h.cfgPath)); got != cfg {
		t.Errorf("config changed:\n%s", got)
	}
	if b := h.configBackups(); len(b) != 0 || len(rec.ConfigEdits) != 0 || rec.ManualInstructions != "" {
		t.Errorf("config backups %v, edits %v, instructions %q", b, rec.ConfigEdits, rec.ManualInstructions)
	}

	// The keyring no longer hands out the old key for the live path, and
	// knows the archived key for later rollbacks.
	if s, err := e.Keyring.Signer(context.Background(), h.keyPath); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != job.NewFingerprint {
		t.Errorf("keyring signer for the live path: %v", err)
	}
	if s, err := e.Keyring.Signer(context.Background(), archived); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != h.oldFP() {
		t.Errorf("keyring signer for the archived key: %v", err)
	}
	// A finalised job cannot be finalised again or retried.
	if err := e.Finalize(context.Background(), job.ID, true); err == nil {
		t.Error("second Finalize succeeded")
	}
	if err := e.Retry(context.Background(), job.ID, []string{"config:a"}); err == nil {
		t.Error("Retry of a finalised job succeeded")
	}
}

// Without force every host must be done (design §5.4 step 4). The only
// exception is a host that is unsupported because the old key was not in its
// authorized_keys: it never trusted the old key. Every other host, rolled
// back and otherwise unsupported ones included, needs force and is listed in
// ForcedHosts.
func TestFinalizeRequiresAllDoneUnlessForced(t *testing.T) {
	h := newHarness(t, "config:a", "config:b", "config:c", "config:d", "config:e", "config:f")
	otherSigner := mustSigner(t)
	h.net.held = append(h.net.held, otherSigner.PublicKey())
	h.net.with(func() {
		h.net.servers["config:b"].FailVerify = true
		h.net.servers["config:e"].symlink = true
		// f lets the user in with another key and never had the old one.
		h.net.servers["config:f"].data = []byte(authLine(otherSigner.PublicKey()))
	})
	h.exempt = map[string]bool{"config:f": true} // it never had the old key
	job := h.start(h.engine())
	for id, want := range map[string]HostState{"config:b": HostFailed, "config:e": HostUnsupported, "config:f": HostUnsupported} {
		if got := hostJob(t, job, id).State; got != want {
			t.Fatalf("%s: %s, want %s", id, got, want)
		}
	}
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:d"); err != nil {
		t.Fatal(err)
	}
	// An interrupted host in a job marked as awaiting finalisation: the
	// job state alone must not be trusted.
	stored := h.loadJob(job.ID)
	stored.Hosts[stored.hostIndex("config:c")].State = HostNewAdded
	stored.Hosts[stored.hostIndex("config:c")].Error = "interrupted (context canceled); resume the job to continue"
	stored.State = JobAwaitingFinalize
	if err := h.store.Save(stored); err != nil {
		t.Fatal(err)
	}

	err := h.engine().Finalize(context.Background(), job.ID, false)
	if !errors.Is(err, ErrNotAllHostsDone) {
		t.Fatalf("got %v, want ErrNotAllHostsDone", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "some hosts are not done; use force to finish anyway") {
		t.Errorf("message %q", msg)
	}
	for _, id := range []string{"config:b", "config:c", "config:d", "config:e"} {
		if !strings.Contains(msg, id) {
			t.Errorf("message %q does not name %s", msg, id)
		}
	}
	for _, id := range []string{"config:a", "config:f"} {
		if strings.Contains(msg, id) {
			t.Errorf("message %q names %s", msg, id)
		}
	}
	// Nothing moved.
	if !bytes.Equal(readFile(t, h.keyPath), h.oldPriv) {
		t.Error("live key changed")
	}
	assertKeyFP(t, job.StagedPath, job.NewFingerprint)
	assertMissing(t, filepath.Join(h.sshDir, "rossh-archive"))
	if j := h.loadJob(job.ID); j.State != JobAwaitingFinalize || j.Finalize != nil {
		t.Fatalf("job changed: %s %+v", j.State, j.Finalize)
	}

	if err := h.engine().Finalize(context.Background(), job.ID, true); err != nil {
		t.Fatal(err)
	}
	h.assertJobInvariant(job.ID, "after forced finalize")
	j := h.loadJob(job.ID)
	if j.State != JobFinalized || !j.Finalize.Forced || !slices.Equal(j.Finalize.ForcedHosts, []string{"config:b", "config:c", "config:d", "config:e"}) {
		t.Fatalf("state %s record %+v", j.State, j.Finalize)
	}

	// Only jobs awaiting finalisation can be finalised.
	running := newHarness(t, "config:a")
	rj := running.start(running.engine())
	rs := running.loadJob(rj.ID)
	rs.State = JobRunning
	if err := running.store.Save(rs); err != nil {
		t.Fatal(err)
	}
	if err := running.engine().Finalize(context.Background(), rj.ID, true); err == nil {
		t.Error("finalised a running job")
	}
}

func TestFinalizeTypeChangeUsesDefaultNameWhenFree(t *testing.T) {
	h := newKeyHarness(t, keys.KeyRSA, "id_rsa", "config:a")
	cfg := "Host a\n    HostName a.example.com\n"
	h.writeConfig(cfg)
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	h.assertJobInvariant(job.ID, "after finalize")
	live := filepath.Join(h.sshDir, "id_ed25519")
	j := h.loadJob(job.ID)
	if j.Finalize.LivePrivatePath != live {
		t.Fatalf("live path %q, want %q", j.Finalize.LivePrivatePath, live)
	}
	assertKeyFP(t, live, job.NewFingerprint)
	assertMode(t, live, 0o600)
	if _, err := os.Stat(live + ".pub"); err != nil {
		t.Error(err)
	}
	assertMissing(t, h.keyPath, h.keyPath+".pub", job.StagedPath, job.StagedPath+".pub")
	archived := filepath.Join(h.archiveDir(), "id_rsa")
	if !bytes.Equal(readFile(t, archived), h.oldPriv) || !bytes.Equal(readFile(t, archived+".pub"), h.oldPubF) {
		t.Error("archive does not hold the old key pair")
	}
	// OpenSSH finds id_ed25519 on its own: no config edits.
	if got := string(readFile(t, h.cfgPath)); got != cfg {
		t.Errorf("config changed:\n%s", got)
	}
	if b := h.configBackups(); len(b) != 0 || len(j.Finalize.ConfigEdits) != 0 {
		t.Errorf("config backups %v, edits %v", b, j.Finalize.ConfigEdits)
	}
}

func TestFinalizeTypeChangeNameTakenEditsConfig(t *testing.T) {
	h := newKeyHarness(t, keys.KeyRSA, "id_rsa", "config:a", "config:b")
	other := h.writeOtherKey("id_ed25519")
	cfg := "Host a\n    HostName a.example.com\n    IdentityFile " + h.keyPath + "\n\nHost b\n    HostName b.example.com\n"
	h.writeConfig(cfg)
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	h.assertJobInvariant(job.ID, "after finalize")
	live := filepath.Join(h.sshDir, "id_ed25519_rossh_20261208")
	j := h.loadJob(job.ID)
	rec := j.Finalize
	if rec.LivePrivatePath != live {
		t.Fatalf("live path %q, want %q", rec.LivePrivatePath, live)
	}
	assertKeyFP(t, live, job.NewFingerprint)
	if !bytes.Equal(readFile(t, filepath.Join(h.sshDir, "id_ed25519")), other) {
		t.Error("the existing id_ed25519 was touched")
	}

	// Both hosts now name the new key; a's old line is gone.
	c, err := sshconfig.Load(h.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"a", "b"} {
		if got := c.Resolve(alias).IdentityFiles; !slices.Equal(got, []string{live}) {
			t.Errorf("%s IdentityFiles = %v, want [%s]", alias, got, live)
		}
	}
	backup := h.cfgPath + ".rossh-" + testTS
	if rec.ConfigBackups[h.cfgPath] != backup || string(readFile(t, backup)) != cfg {
		t.Errorf("config backups %v", rec.ConfigBackups)
	}
	assertMode(t, backup, 0o600)
	if len(rec.ConfigEdits) == 0 || rec.ManualInstructions != "" || rec.ConfigError != "" {
		t.Errorf("record %+v", rec)
	}
}

func TestFinalizeUntypedNameStaysInPlaceOnTypeChange(t *testing.T) {
	h := newKeyHarness(t, keys.KeyRSA, "work", "config:a")
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	h.assertJobInvariant(job.ID, "after finalize")
	j := h.loadJob(job.ID)
	if j.Finalize.LivePrivatePath != h.keyPath {
		t.Fatalf("live path %q, want %q", j.Finalize.LivePrivatePath, h.keyPath)
	}
	assertKeyFP(t, h.keyPath, job.NewFingerprint)
	if !bytes.Equal(readFile(t, filepath.Join(h.archiveDir(), "work")), h.oldPriv) {
		t.Error("archive does not hold the old key")
	}
	if len(j.Finalize.ConfigEdits) != 0 || len(h.configBackups()) != 0 {
		t.Error("config was edited")
	}
	assertMissing(t, h.cfgPath)
}

func TestFinalizeWithMatchStoresInstructions(t *testing.T) {
	h := newKeyHarness(t, keys.KeyRSA, "id_rsa", "config:a")
	h.writeOtherKey("id_ed25519")
	cfg := "Host a\n    HostName a.example.com\n    IdentityFile " + h.keyPath + "\n\nMatch host foo\n    User x\n"
	h.writeConfig(cfg)
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	h.assertJobInvariant(job.ID, "after finalize")
	rec := h.loadJob(job.ID).Finalize
	live := filepath.Join(h.sshDir, "id_ed25519_rossh_20261208")
	if !strings.Contains(rec.ManualInstructions, "IdentityFile") || !strings.Contains(rec.ManualInstructions, filepath.Base(live)) {
		t.Errorf("instructions %q", rec.ManualInstructions)
	}
	if got := string(readFile(t, h.cfgPath)); got != cfg {
		t.Errorf("config changed:\n%s", got)
	}
	if len(rec.ConfigEdits) != 0 || len(rec.ConfigBackups) != 0 || len(h.configBackups()) != 0 {
		t.Errorf("edits %v backups %v", rec.ConfigEdits, rec.ConfigBackups)
	}
}

func TestFinalizeUpdatesAgentOnlyIfOldLoaded(t *testing.T) {
	agentFPs := func(t *testing.T, h *harness) []string {
		t.Helper()
		list, err := h.agent.List()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, k := range list {
			out = append(out, ssh.FingerprintSHA256(k))
		}
		slices.Sort(out)
		return out
	}
	addKey := func(t *testing.T, h *harness, pem []byte) string {
		t.Helper()
		raw, err := ssh.ParseRawPrivateKey(pem)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.agent.Add(agentKey(raw)); err != nil {
			t.Fatal(err)
		}
		s, _ := ssh.NewSignerFromKey(raw)
		return ssh.FingerprintSHA256(s.PublicKey())
	}

	t.Run("loaded", func(t *testing.T) {
		h := newHarness(t, "config:a")
		addKey(t, h, h.oldPriv)
		job := h.start(h.engine())
		if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
			t.Fatal(err)
		}
		if got := agentFPs(t, h); !slices.Equal(got, []string{job.NewFingerprint}) {
			t.Errorf("agent holds %v, want only the new key", got)
		}
		if rec := h.loadJob(job.ID).Finalize; !rec.AgentUpdated || rec.AgentError != "" {
			t.Errorf("record %+v", rec)
		}
	})
	t.Run("not loaded", func(t *testing.T) {
		h := newHarness(t, "config:a")
		other := addKey(t, h, h.writeOtherKey("other"))
		job := h.start(h.engine())
		if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
			t.Fatal(err)
		}
		if got := agentFPs(t, h); !slices.Equal(got, []string{other}) {
			t.Errorf("agent holds %v, want only %s", got, other)
		}
		if rec := h.loadJob(job.ID).Finalize; rec.AgentUpdated {
			t.Errorf("record %+v", rec)
		}
	})
	t.Run("no agent", func(t *testing.T) {
		h := newHarness(t, "config:a")
		h.noAgent = true
		job := h.start(h.engine())
		if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
			t.Fatal(err)
		}
		if rec := h.loadJob(job.ID).Finalize; rec.AgentUpdated || rec.AgentError != "" {
			t.Errorf("record %+v", rec)
		}
	})
}

func TestFinalizeUpdatesManualHosts(t *testing.T) {
	h := newKeyHarness(t, keys.KeyECDSA, "id_ecdsa", "config:a")
	m, err := h.manual.Save(inventory.ManualHost{HostName: "m.example.com", IdentityFile: h.keyPath})
	if err != nil {
		t.Fatal(err)
	}
	job := h.start(h.engine())
	if err := h.engine().Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatal(err)
	}
	live := filepath.Join(h.sshDir, "id_ed25519")
	list, err := h.manual.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != m.ID || list[0].IdentityFile != live {
		t.Fatalf("manual hosts %+v", list)
	}
}

func agentKey(raw any) agent.AddedKey { return agent.AddedKey{PrivateKey: raw} }
