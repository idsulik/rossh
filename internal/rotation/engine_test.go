package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

var testNow = time.Date(2026, 12, 8, 6, 5, 3, 0, time.UTC)

// harness is a temp ~/.ssh with an old key, a fake network of servers that
// trust it, and a job store. Every event and every write is checked against
// the lockout invariant.
type harness struct {
	t       *testing.T
	sshDir  string
	keyPath string
	oldPriv []byte
	oldPubF []byte // contents of the .pub file
	oldPub  ssh.PublicKey
	oldLine string // authorized_keys line of the old key, without EOL
	other1  string
	other2  string
	net     *fakeNet
	store   *Store
	hosts   []inventory.Host
	// agent stands in for ssh-agent; Finalize and RevertJob update it.
	agent agent.Agent
	// noAgent makes the engine find no ssh-agent.
	noAgent bool
	manual  *inventory.ManualStore
	cfgPath string
	// exempt are hosts outside the lockout promise, such as a host whose
	// authorized_keys never had the old key.
	exempt map[string]bool
}

func newHarness(t *testing.T, hostIDs ...string) *harness {
	t.Helper()
	return newKeyHarness(t, keys.KeyEd25519, "id_ed25519", hostIDs...)
}

// newKeyHarness is newHarness with an old key of type typ at ~/.ssh/name.
func newKeyHarness(t *testing.T, typ keys.KeyType, name string, hostIDs ...string) *harness {
	t.Helper()
	dir := t.TempDir()
	sshDir := filepath.Join(dir, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv, line, pub, err := keys.Generate(typ, 0, "user@laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, name)
	if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", line, 0o600); err != nil {
		t.Fatal(err)
	}

	h := &harness{
		t:       t,
		sshDir:  sshDir,
		keyPath: keyPath,
		oldPriv: priv,
		oldPubF: line,
		oldPub:  pub,
		oldLine: strings.TrimSpace(string(line)),
		other1:  otherKeyLine(t, "alice@desk"),
		other2:  otherKeyLine(t, ""),
		net:     newFakeNet(pub),
		store:   &Store{Dir: filepath.Join(dir, "data", "jobs")},
		agent:   agent.NewKeyring(),
		manual:  &inventory.ManualStore{Path: filepath.Join(dir, "data", "hosts.json")},
		cfgPath: filepath.Join(sshDir, "config"),
	}
	for _, id := range hostIDs {
		h.hosts = append(h.hosts, inventory.Host{ID: id, Alias: id, Endpoint: id + ".example.com:22:deploy"})
		h.net.add(id, h.defaultFile())
	}
	t.Cleanup(h.checkViolations)
	return h
}

// defaultFile is an authorized_keys file with the old key between other
// lines, a comment and a blank line.
func (h *harness) defaultFile() string {
	return "# managed by hand\n" + h.other1 + "\n" + h.oldLine + "\n\n" + h.other2 + "\n"
}

func otherKeyLine(t *testing.T, comment string) string {
	t.Helper()
	_, line, _, err := keys.Generate(keys.KeyEd25519, 0, comment, nil)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(line))
}

func (h *harness) engine() *Engine {
	return &Engine{
		Store:     h.store,
		Connector: h.net,
		Keyring:   keys.NewKeyring(nil),
		Hosts:     func() ([]inventory.Host, error) { return h.hosts, nil },
		Workers:   4,
		Now:       func() time.Time { return testNow },
		OnEvent:   h.onEvent,

		SSHDir:        h.sshDir,
		SSHConfigPath: h.cfgPath,
		Manual:        h.manual,
		Agent: func() (agent.Agent, io.Closer, error) {
			if h.noAgent {
				return nil, nil, sshclient.ErrNoAgent
			}
			return h.agent, io.NopCloser(nil), nil
		},
	}
}

// jobKeys returns the fingerprints of the keys the user holds for a job,
// as the promise defines them: the key at the job's original path, at its
// live path, and the files directly in its archive directory. The staged key
// counts only while the job still holds it, before finalisation. Temporary
// files, reverted-new/ and any other file under ~/.ssh do not count.
func (h *harness) jobKeys(jobID string) map[string]bool {
	h.t.Helper()
	j := h.loadJob(jobID)
	fps := map[string]bool{}
	add := func(p string) {
		if fp, err := fileFingerprint(p); err == nil {
			fps[fp] = true
		}
	}
	add(j.OldKey.PrivatePath)
	if j.State == JobRunning || j.State == JobAwaitingFinalize {
		add(j.StagedPath)
	}
	if rec := j.Finalize; rec != nil {
		add(rec.LivePrivatePath)
		if rec.ArchiveDir != "" {
			entries, err := os.ReadDir(rec.ArchiveDir)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				h.t.Fatal(err)
			}
			for _, de := range entries {
				if de.Type().IsRegular() && !strings.HasSuffix(de.Name(), ".rossh-tmp") {
					add(filepath.Join(rec.ArchiveDir, de.Name()))
				}
			}
		}
	}
	return fps
}

// assertJobInvariant checks the promise of finalisation, rollback and
// revert: every host accepts a key of jobKeys.
func (h *harness) assertJobInvariant(jobID, when string) {
	h.t.Helper()
	fps := h.jobKeys(jobID)
	h.net.with(func() {
		for id, s := range h.net.servers {
			if !h.exempt[id] && !s.acceptsAnyFP(fps) {
				h.t.Errorf("%s: host %s accepts no key at the job's paths or in its archive:\n%s", when, id, s.data)
			}
		}
	})
}

func (h *harness) request(hostIDs ...string) StartRequest {
	if len(hostIDs) == 0 {
		for _, host := range h.hosts {
			hostIDs = append(hostIDs, host.ID)
		}
	}
	return StartRequest{KeyPath: h.keyPath, HostIDs: hostIDs, NewType: keys.KeyEd25519}
}

// onEvent checks the lockout invariant after every persisted step.
func (h *harness) onEvent(ev Event) {
	if ev.Job == nil || ev.JobID != ev.Job.ID {
		h.t.Errorf("malformed event %+v", ev)
		return
	}
	if ev.Job.NewAuthorizedLine != "" {
		h.net.hold(parsePub(h.t, ev.Job.NewAuthorizedLine))
	}
	h.assertInvariant(fmt.Sprintf("after event (hosts %v)", hostStates(ev.Job)))
}

func (h *harness) assertInvariant(when string) {
	h.t.Helper()
	h.net.with(func() {
		for id, s := range h.net.servers {
			if !h.exempt[id] && !s.invariantHolds(h.net.invariant) {
				h.t.Errorf("%s: host %s accepts no key the user holds:\n%s", when, id, s.data)
			}
		}
	})
}

func (h *harness) checkViolations() {
	h.net.late.Wait() // late writes land before the verdict
	h.net.with(func() {
		for id, s := range h.net.servers {
			for _, v := range s.violations {
				h.t.Errorf("host %s: %s", id, v)
			}
		}
	})
}

func (h *harness) server(id string) *fakeServer {
	var s *fakeServer
	h.net.with(func() { s = h.net.servers[id] })
	return s
}

func (h *harness) data(id string) string {
	var d string
	h.net.with(func() { d = string(h.net.servers[id].data) })
	return d
}

func hostStates(j *Job) []string {
	var out []string
	for _, hj := range j.Hosts {
		out = append(out, hj.HostID+"="+string(hj.State))
	}
	return out
}

func parsePub(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse %q: %v", line, err)
	}
	return pub
}

// countFP returns how many key lines in data have fingerprint fp.
func countFP(data, fp string) int {
	return len(authkeys.Parse([]byte(data)).IndexOf(fp))
}

func hostJob(t *testing.T, j *Job, id string) HostJob {
	t.Helper()
	for _, hj := range j.Hosts {
		if hj.HostID == id {
			return hj
		}
	}
	t.Fatalf("job has no host %s", id)
	return HostJob{}
}

func (h *harness) loadJob(id string) *Job {
	h.t.Helper()
	j, err := h.store.Load(id)
	if err != nil {
		h.t.Fatal(err)
	}
	return j
}

func (h *harness) oldFP() string { return ssh.FingerprintSHA256(h.oldPub) }

func TestHappyPathRotatesAllHosts(t *testing.T) {
	h := newHarness(t, "config:a", "config:b", "config:c")
	orig := h.defaultFile()

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	if job.State != JobAwaitingFinalize {
		t.Fatalf("job state = %s, want %s", job.State, JobAwaitingFinalize)
	}
	if job.NewFingerprint == "" || job.NewFingerprint == h.oldFP() {
		t.Fatalf("bad new fingerprint %q", job.NewFingerprint)
	}
	for _, host := range h.hosts {
		hj := hostJob(t, job, host.ID)
		if hj.State != HostDone || hj.Error != "" {
			t.Fatalf("%s: state %s error %q", host.ID, hj.State, hj.Error)
		}
		if want := "rossh 2026-12-08"; !strings.HasSuffix(hj.NewLine, "user@laptop "+want) {
			t.Errorf("%s: new line %q lacks comment suffix", host.ID, hj.NewLine)
		}
		if !slices.Equal(hj.OldLines, []string{h.oldLine}) || hj.OldLineIndex != 2 {
			t.Errorf("%s: OldLines %q at %d", host.ID, hj.OldLines, hj.OldLineIndex)
		}
		got := h.data(host.ID)
		if want := strings.Replace(orig, h.oldLine, hj.NewLine, 1); got != want {
			t.Errorf("%s: file =\n%q\nwant\n%q", host.ID, got, want)
		}
		if countFP(got, job.NewFingerprint) != 1 || countFP(got, h.oldFP()) != 0 {
			t.Errorf("%s: expected only the new key, got\n%s", host.ID, got)
		}
		s := h.server(host.ID)
		if b, ok := s.backups[hj.BackupPath]; !ok || string(b) != orig {
			t.Errorf("%s: backup %q missing or wrong", host.ID, hj.BackupPath)
		}
		if hj.BackupPath != ".ssh/authorized_keys.rossh-20261208T060503Z" {
			t.Errorf("%s: backup path %q", host.ID, hj.BackupPath)
		}
	}

	// The live key is untouched; the staged key sits next to it.
	if b, _ := os.ReadFile(h.keyPath); !bytes.Equal(b, h.oldPriv) {
		t.Error("live private key changed")
	}
	if b, _ := os.ReadFile(h.keyPath + ".pub"); !bytes.Equal(b, h.oldPubF) {
		t.Error("live public key changed")
	}
	if job.StagedPath != h.keyPath+".rossh-new" {
		t.Errorf("staged path %q", job.StagedPath)
	}
	for _, p := range []string{job.StagedPath, job.StagedPath + ".pub"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", p, fi.Mode().Perm())
		}
	}
	s, err := keys.LoadSigner(job.StagedPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(s.PublicKey()) != job.NewFingerprint {
		t.Error("staged key does not match the job")
	}
	if job.OldKey.Fingerprint != h.oldFP() || job.OldKey.PrivatePath != h.keyPath || job.OldKey.PublicPath != h.keyPath+".pub" || job.OldKey.Type != keys.KeyEd25519 {
		t.Errorf("old key ref %+v", job.OldKey)
	}

	stored := h.loadJob(job.ID)
	if stored.State != JobAwaitingFinalize || len(stored.Hosts) != 3 {
		t.Errorf("stored job %+v", stored)
	}
}

func TestOptionsCopiedToNewLine(t *testing.T) {
	h := newHarness(t, "config:a")
	opts := `from="10.0.0.0/8",no-pty,command="echo hi there"`
	orig := h.other1 + "\n" + opts + " " + h.oldLine + "\n"
	h.net.with(func() { h.net.servers["config:a"].data = []byte(orig) })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostDone {
		t.Fatalf("state %s: %s", hj.State, hj.Error)
	}
	f := authkeys.Parse([]byte(h.data("config:a")))
	idx := f.IndexOf(job.NewFingerprint)
	if len(idx) != 1 || idx[0] != 1 {
		t.Fatalf("new key at %v", idx)
	}
	if got := f.Lines[1].Options; got != opts {
		t.Errorf("options = %q, want %q", got, opts)
	}
	if f.Lines[1].Comment != "user@laptop rossh 2026-12-08" {
		t.Errorf("comment = %q", f.Lines[1].Comment)
	}
	if f.Lines[0].Raw != h.other1 {
		t.Error("other line changed")
	}
}

func TestVerifyFailureRemovesNewAndKeepsOld(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	orig := h.defaultFile()
	h.net.with(func() { h.net.servers["config:a"].FailVerify = true })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || hj.Error == "" {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != orig {
		t.Errorf("file not restored:\n%q\nwant\n%q", got, orig)
	}
	if len(h.server("config:a").writes) != 2 {
		t.Errorf("writes = %d, want add + undo", len(h.server("config:a").writes))
	}
	if b := hostJob(t, job, "config:b"); b.State != HostDone {
		t.Errorf("other host: %s %s", b.State, b.Error)
	}
	if job.State != JobAwaitingFinalize {
		t.Errorf("job state %s", job.State)
	}
}

func TestRemoveWriteFailureIsPartial(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].FailWriteN = 2 })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostPartial || hj.Error == "" {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	got := h.data("config:a")
	if countFP(got, h.oldFP()) != 1 || countFP(got, job.NewFingerprint) != 1 {
		t.Errorf("want both keys, got\n%s", got)
	}
}

func TestDropAfterAddThenResume(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].DropAfterAdd = true })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State == HostDone || hj.Error == "" {
		t.Fatalf("state %s error %q, want an unfinished host with an error", hj.State, hj.Error)
	}
	if got := h.data("config:a"); countFP(got, h.oldFP()) != 1 {
		t.Fatalf("old key must be untouched:\n%s", got)
	}

	// The link comes back; a new process resumes the job.
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.offline, s.DropAfterAdd = false, false
	})
	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	if got := hostJob(t, j, "config:a"); got.State != HostDone || got.Error != "" {
		t.Fatalf("after resume: %s %q", got.State, got.Error)
	}
	got := h.data("config:a")
	if countFP(got, j.NewFingerprint) != 1 || countFP(got, h.oldFP()) != 0 {
		t.Errorf("want exactly one new line and no old line:\n%s", got)
	}
	if len(h.server("config:a").backups) != 1 {
		t.Error("resume made a second backup")
	}
	if j.State != JobAwaitingFinalize {
		t.Errorf("job state %s", j.State)
	}
}

func TestRetryFailedHost(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	h.net.with(func() { h.net.servers["config:a"].FailVerify = true })
	e := h.engine()

	job, err := e.Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostFailed {
		t.Fatalf("state %s", hj.State)
	}
	writesB := len(h.server("config:b").writes)

	h.net.with(func() { h.net.servers["config:a"].FailVerify = false })
	if err := e.Retry(context.Background(), job.ID, []string{"config:a"}); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	if hj := hostJob(t, j, "config:a"); hj.State != HostDone || hj.Error != "" {
		t.Fatalf("after retry: %s %q", hj.State, hj.Error)
	}
	got := h.data("config:a")
	if countFP(got, j.NewFingerprint) != 1 || countFP(got, h.oldFP()) != 0 {
		t.Errorf("file after retry:\n%s", got)
	}
	if len(h.server("config:a").backups) != 1 {
		t.Error("retry made a second backup")
	}
	if len(h.server("config:b").writes) != writesB {
		t.Error("retry touched a host that was not selected")
	}
	if err := e.Retry(context.Background(), job.ID, []string{"config:nope"}); err == nil {
		t.Error("retry of an unknown host succeeded")
	}
}

func TestHostStepSymlinkIsUnsupported(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].symlink = true })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostUnsupported || !strings.Contains(hj.Error, "symlink") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	s := h.server("config:a")
	if s.writeCalls != 0 || len(s.backups) != 0 {
		t.Errorf("writes %d backups %d, want none", s.writeCalls, len(s.backups))
	}
}

func TestHostStepOldKeyMissingIsUnsupported(t *testing.T) {
	h := newHarness(t, "config:a")
	orig := h.other1 + "\n"
	h.net.with(func() { h.net.servers["config:a"].data = []byte(orig) })
	// The edit session needs a key the host accepts.
	h.net.held = append(h.net.held, parsePub(t, h.other1))
	h.net.invariant = append(h.net.invariant, parsePub(t, h.other1))

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostUnsupported || !strings.Contains(hj.Error, "not found") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	s := h.server("config:a")
	if s.writeCalls != 0 || len(s.backups) != 0 || hj.BackupPath != "" {
		t.Errorf("writes %d backups %d, want none", s.writeCalls, len(s.backups))
	}
	if h.data("config:a") != orig {
		t.Error("file changed")
	}
}

func TestBackupForeignOwnerIsUnsupported(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() {
		h.net.servers["config:a"].BackupErr = fmt.Errorf("backup: .ssh/authorized_keys %w", remote.ErrForeignOwner)
	})

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostUnsupported || !strings.Contains(hj.Error, "another user") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if h.server("config:a").writeCalls != 0 {
		t.Error("an unsupported host was written")
	}
}

func TestStartRejectsDuplicateEndpoints(t *testing.T) {
	h := newHarness(t, "config:a", "manual:b")
	h.hosts[1].Endpoint = h.hosts[0].Endpoint
	connected := false
	h.net.onConnect = func(string, sshclient.AuthMode) error { connected = true; return nil }

	_, err := h.engine().Start(context.Background(), h.request())
	if !errors.Is(err, ErrDuplicateEndpoint) {
		t.Fatalf("err = %v, want ErrDuplicateEndpoint", err)
	}
	if connected {
		t.Error("connected to a host")
	}
	if _, err := os.Stat(h.keyPath + ".rossh-new"); !errors.Is(err, os.ErrNotExist) {
		t.Error("staged key written for a rejected request")
	}
	if jobs, err := h.store.List(); err != nil || len(jobs) != 0 {
		t.Errorf("jobs %v err %v", jobs, err)
	}

	// The same host twice is the same endpoint too.
	if _, err := h.engine().Start(context.Background(), h.request("config:a", "config:a")); !errors.Is(err, ErrDuplicateEndpoint) {
		t.Errorf("same host twice: err = %v", err)
	}
}

func TestJobPersistedBeforeRemoteChanges(t *testing.T) {
	h := newHarness(t, "config:a", "config:b")
	checked := 0
	h.net.onConnect = func(hostID string, _ sshclient.AuthMode) error {
		if checked > 0 {
			return nil
		}
		checked++
		jobs, err := h.store.List()
		if err != nil || len(jobs) != 1 {
			t.Errorf("at first connection: jobs %v err %v", jobs, err)
			return nil
		}
		j, err := h.store.Load(jobs[0].ID)
		if err != nil {
			t.Errorf("Load: %v", err)
			return nil
		}
		if j.State != JobRunning || j.NewFingerprint == "" || len(j.Hosts) != 2 {
			t.Errorf("persisted job %+v", j)
		}
		for _, hj := range j.Hosts {
			if hj.State != HostPending {
				t.Errorf("host %s already %s", hj.HostID, hj.State)
			}
		}
		if _, err := os.Stat(j.StagedPath); err != nil {
			t.Errorf("staged key not written before remote changes: %v", err)
		}
		return nil
	}
	h.net.onConnect = wrapSerial(h.net.onConnect)

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	if checked != 1 {
		t.Fatal("connector never called")
	}
	for _, hj := range job.Hosts {
		if hj.State != HostDone {
			t.Errorf("%s: %s %s", hj.HostID, hj.State, hj.Error)
		}
	}
}

// wrapSerial serializes calls to f, so test hooks need no locking.
func wrapSerial(f func(string, sshclient.AuthMode) error) func(string, sshclient.AuthMode) error {
	ch := make(chan struct{}, 1)
	return func(id string, m sshclient.AuthMode) error {
		ch <- struct{}{}
		defer func() { <-ch }()
		return f(id, m)
	}
}

func TestStoreNeverContainsPrivateMaterial(t *testing.T) {
	h := newHarness(t, "config:a")
	const passphrase = "correct horse battery staple"
	req := h.request()
	req.Passphrase = passphrase

	job, err := h.engine().Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostDone {
		t.Fatalf("state %s: %s", hj.State, hj.Error)
	}
	entries, err := os.ReadDir(h.store.Dir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("store dir: %v %v", entries, err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(h.store.Dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("PRIVATE KEY")) || bytes.Contains(b, []byte(passphrase)) {
			t.Errorf("%s contains private material:\n%s", e.Name(), b)
		}
	}
	if _, err := keys.LoadSigner(job.StagedPath, nil); !errors.Is(err, keys.ErrPassphraseRequired) {
		t.Errorf("staged key is not encrypted: %v", err)
	}
}

func TestDuplicateOldKeyLinesAllRemovedAndRestorable(t *testing.T) {
	setup := func(t *testing.T) (*harness, string, []string) {
		h := newHarness(t, "config:a")
		dup1 := authkeys.FormatLine("no-pty", h.oldPub, "first copy")
		dup2 := authkeys.FormatLine("", h.oldPub, "second copy")
		orig := h.other1 + "\n" + dup1 + "\n" + h.other2 + "\n" + dup2 + "\n"
		h.net.with(func() { h.net.servers["config:a"].data = []byte(orig) })
		return h, orig, []string{dup1, dup2}
	}

	t.Run("all removed", func(t *testing.T) {
		h, _, dups := setup(t)
		job, err := h.engine().Start(context.Background(), h.request())
		if err != nil {
			t.Fatal(err)
		}
		hj := hostJob(t, job, "config:a")
		if hj.State != HostDone {
			t.Fatalf("state %s: %s", hj.State, hj.Error)
		}
		got := h.data("config:a")
		if countFP(got, h.oldFP()) != 0 || countFP(got, job.NewFingerprint) != 1 {
			t.Fatalf("file:\n%s", got)
		}
		if !slices.Equal(hj.OldLines, dups) || hj.OldLineIndex != 1 {
			t.Fatalf("OldLines %q at %d", hj.OldLines, hj.OldLineIndex)
		}
		if !strings.HasPrefix(hj.NewLine, "no-pty ") {
			t.Errorf("new line %q should copy the first line's options", hj.NewLine)
		}
		// What rollback will do: both lines come back.
		f := authkeys.Parse([]byte(got))
		f.Reinsert(hj.OldLines, hj.OldLineIndex)
		restored := string(f.Bytes())
		for _, d := range dups {
			if !strings.Contains(restored, d+"\n") {
				t.Errorf("line %q not restored:\n%s", d, restored)
			}
		}
	})

	t.Run("restored after final verification fails", func(t *testing.T) {
		h, _, _ := setup(t)
		h.net.with(func() { h.net.servers["config:a"].FailVerifyN = 2 })
		job, err := h.engine().Start(context.Background(), h.request())
		if err != nil {
			t.Fatal(err)
		}
		hj := hostJob(t, job, "config:a")
		if hj.State != HostFailed {
			t.Fatalf("state %s: %s", hj.State, hj.Error)
		}
		s := h.server("config:a")
		afterAdd := string(s.writes[0].data)
		if got := h.data("config:a"); got != afterAdd {
			t.Errorf("file =\n%q\nwant the state before removal\n%q", got, afterAdd)
		}
	})
}

func TestFinalVerifyFailureRestoresOldThroughOpenSession(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].FailVerifyN = 2 })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "restored") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	s := h.server("config:a")
	if len(s.writes) != 3 {
		t.Fatalf("writes = %d, want add, remove, restore", len(s.writes))
	}
	if s.writes[2].session != s.writes[0].session || s.writes[1].session != s.writes[0].session {
		t.Error("the old key was not restored through the original editing session")
	}
	if s.defaultConnects != 1 {
		t.Errorf("default connections = %d, want one editing session", s.defaultConnects)
	}
	got := h.data("config:a")
	if countFP(got, h.oldFP()) != 1 {
		t.Errorf("old key not restored:\n%s", got)
	}
	if got != string(s.writes[0].data) {
		t.Errorf("restore was not exact:\n%q\nwant\n%q", got, s.writes[0].data)
	}
	for _, sess := range s.sessions {
		if !sess.closed {
			t.Errorf("session %d left open", sess.id)
		}
	}
}

func TestCancelAfterRemovalStillVerifiesOrRestores(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failFinal bool
		want      HostState
	}{
		{"final verification passes", false, HostDone},
		{"final verification fails", true, HostFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, "config:a")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h.net.with(func() {
				s := h.net.servers["config:a"]
				s.OnWrite = func(n int) {
					if n == 2 { // the old key was just removed
						cancel()
					}
				}
				if tc.failFinal {
					s.FailVerifyN = 2
				}
			})

			job, err := h.engine().Start(ctx, h.request())
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			hj := hostJob(t, job, "config:a")
			if hj.State != tc.want {
				t.Fatalf("state %s (%s), want %s", hj.State, hj.Error, tc.want)
			}
			got := h.data("config:a")
			if tc.failFinal && countFP(got, h.oldFP()) != 1 {
				t.Errorf("old key not restored after cancellation:\n%s", got)
			}
			if hj2 := hostJob(t, h.loadJob(job.ID), "config:a"); hj2.State != tc.want {
				t.Errorf("persisted state %s", hj2.State)
			}
		})
	}
}

func TestResumeAfterOldRemovedUsesStagedKey(t *testing.T) {
	h := newHarness(t, "config:a")
	// The link drops right after the old key is removed, before the final
	// verification.
	h.net.with(func() { h.net.servers["config:a"].DropAfterWriteN = 2 })

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State == HostDone || hj.Error == "" {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); countFP(got, job.NewFingerprint) != 1 {
		t.Fatalf("new key missing:\n%s", got)
	}

	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.offline, s.DropAfterWriteN = false, 0
	})
	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	if got := hostJob(t, j, "config:a"); got.State != HostDone {
		t.Fatalf("after resume: %s %q", got.State, got.Error)
	}
	s := h.server("config:a")
	if last := s.defaultAuthed[len(s.defaultAuthed)-1]; last != j.NewFingerprint {
		t.Errorf("resumed editing session authenticated with %s, want the staged key", last)
	}
	if len(hostJob(t, j, "config:a").OldLines) != 1 {
		t.Error("OldLines lost on resume")
	}
}

func TestRemovalSkippedWhenNewKeyVanished(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.OnVerified = func(n int) {
			if n != 1 {
				return
			}
			// Someone else edits the file between verification and removal.
			h.net.with(func() {
				f := authkeys.Parse(s.data)
				for _, l := range f.Lines {
					if l.IsKey && l.Fingerprint != h.oldFP() && strings.Contains(l.Comment, "rossh") {
						f.RemoveFingerprint(l.Fingerprint)
					}
				}
				s.data = f.Bytes()
			})
		}
	})

	job, err := h.engine().Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State == HostDone || hj.Error == "" {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); countFP(got, h.oldFP()) != 1 {
		t.Errorf("old key removed although the new key was gone:\n%s", got)
	}
	if len(h.server("config:a").writes) != 1 {
		t.Errorf("writes = %d, want only the add", len(h.server("config:a").writes))
	}
}

func TestHostTimeoutClosesSession(t *testing.T) {
	h := newHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].HangReads = true })
	e := h.engine()
	e.HostTimeout = 50 * time.Millisecond

	job, err := e.Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "deadline") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	s := h.server("config:a")
	if len(s.sessions) == 0 || !s.sessions[0].closed {
		t.Error("session not closed after the timeout")
	}
	if s.writeCalls != 0 {
		t.Error("written after a timeout")
	}
}

func TestWorkerPoolIsBounded(t *testing.T) {
	var ids []string
	for i := range 7 {
		ids = append(ids, fmt.Sprintf("config:h%d", i))
	}
	h := newHarness(t, ids...)
	h.net.onConnect = func(string, sshclient.AuthMode) error { time.Sleep(2 * time.Millisecond); return nil }
	e := h.engine()
	e.Workers = 2

	job, err := e.Start(context.Background(), h.request())
	if err != nil {
		t.Fatal(err)
	}
	for _, hj := range job.Hosts {
		if hj.State != HostDone {
			t.Errorf("%s: %s %s", hj.HostID, hj.State, hj.Error)
		}
	}
	var maxOpen int
	h.net.with(func() { maxOpen = h.net.maxOpenEdit })
	if maxOpen > 2 {
		t.Errorf("%d editing sessions open at once, want at most 2", maxOpen)
	}
}

func TestStartRefusesExistingStagedKey(t *testing.T) {
	h := newHarness(t, "config:a")
	staged := h.keyPath + ".rossh-new"
	if err := os.WriteFile(staged, []byte("staged key of an unfinished rotation"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.engine().Start(context.Background(), h.request()); err == nil {
		t.Fatal("Start overwrote an existing staged key")
	}
	if b, _ := os.ReadFile(staged); string(b) != "staged key of an unfinished rotation" {
		t.Error("existing staged key changed")
	}
	if len(h.server("config:a").sessions) != 0 {
		t.Error("connected despite refusing")
	}
	if jobs, _ := h.store.List(); len(jobs) != 0 {
		t.Error("job stored")
	}
}

func TestStoreListNewestFirst(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	for i, id := range []string{"a", "c", "b"} {
		if err := s.Save(&Job{ID: id, CreatedAt: testNow.Add(time.Duration(i) * time.Minute), State: JobRunning}); err != nil {
			t.Fatal(err)
		}
	}
	jobs, err := s.List()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, j := range jobs {
		got = append(got, j.ID)
	}
	if !slices.Equal(got, []string{"b", "c", "a"}) {
		t.Errorf("order %v", got)
	}
	if _, err := s.Load("../evil"); err == nil {
		t.Error("Load accepted a path")
	}
}

func TestCancelDuringVerificationLeavesHostsResumable(t *testing.T) {
	h := newHarness(t, "config:a", "config:b", "config:c")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.net.onConnect = wrapSerial(func(_ string, mode sshclient.AuthMode) error {
		if mode.Only != nil {
			cancel() // the app is closed while the new key is being verified
		}
		return nil
	})
	e := h.engine()
	e.Workers = 1

	job, err := e.Start(ctx, h.request())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if job.State != JobRunning {
		t.Errorf("job state %s, want %s", job.State, JobRunning)
	}
	a := hostJob(t, job, "config:a")
	if a.State != HostNewAdded || !strings.Contains(a.Error, "interrupted") {
		t.Fatalf("host a: %s %q, want an interrupted new_added host", a.State, a.Error)
	}
	if got := h.data("config:a"); countFP(got, h.oldFP()) != 1 || countFP(got, job.NewFingerprint) != 1 {
		t.Errorf("host a should hold both keys:\n%s", got)
	}
	for _, hj := range job.Hosts {
		if !hj.State.inProgress() {
			t.Errorf("%s: %s, want a state Resume continues", hj.HostID, hj.State)
		}
	}

	h.net.onConnect = nil
	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	for _, hj := range j.Hosts {
		if hj.State != HostDone || hj.Error != "" {
			t.Errorf("%s after resume: %s %q", hj.HostID, hj.State, hj.Error)
		}
		if got := h.data(hj.HostID); countFP(got, j.NewFingerprint) != 1 || countFP(got, h.oldFP()) != 0 {
			t.Errorf("%s after resume:\n%s", hj.HostID, got)
		}
	}
	if j.State != JobAwaitingFinalize {
		t.Errorf("job state %s", j.State)
	}
}
