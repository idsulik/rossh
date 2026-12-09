//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// These tests run whole rotations with the real engine against OpenSSH
// containers and judge the outcome only from the outside: the bytes of
// authorized_keys as root reads them with docker, and fresh logins that
// offer exactly one key (sshclient Only mode), made with a dialer that
// shares nothing with the engine.
//
// The local side lives in a temporary HOME: ~/.ssh holds the key being
// rotated, a real ssh_config naming the containers and a known_hosts file.
// SSH_AUTH_SOCK is unset and every host sets IdentityAgent none, so no
// ssh-agent is ever used. sshconfig resolves "~" and the default identity
// files against the home directory it saw at start-up, which is the real
// one, so the generated config names every file by its absolute path.

// e2eNow is the clock of every engine here. The new key's comment and the
// backup names derive from it.
var e2eNow = time.Date(2026, 12, 8, 10, 15, 0, 0, time.UTC)

const (
	// e2eOldComment is the comment of the key being rotated.
	e2eOldComment = "alice@laptop"
	// e2eNewComment is the comment rossh gives the new key's line.
	e2eNewComment = e2eOldComment + " rossh 2026-12-08"
	// e2eBackup is the backup every host gets.
	e2eBackup = "authorized_keys.rossh-20261208T101500Z"
)

// e2e is the local side of a rotation.
type e2e struct {
	sshDir  string
	keyPath string // the key being rotated: ~/.ssh/id_ed25519
	old     ssh.Signer
	oldLine string // the old key in authorized_keys format, with its comment
	store   *rotation.Store
	hosts   []*e2eHost
	// passphrase encrypts the new key when not empty, and is what the
	// engines' keyrings answer when asked.
	passphrase string
	prompts    map[string]int // passphrase prompts by key path
	mu         sync.Mutex
}

// e2eHost is a container named in the generated ssh_config.
type e2eHost struct {
	alias string
	srv   *SSHD
	jump  *e2eHost // jump host, or nil
}

func (h *e2eHost) id() string { return "config:" + h.alias }

func newE2E(t *testing.T) *e2e {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_AUTH_SOCK", "")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	priv, line, _, err := keys.Generate(keys.KeyEd25519, 0, e2eOldComment, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(keyPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath+".pub", line, 0o644); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return &e2e{
		sshDir:  sshDir,
		keyPath: keyPath,
		old:     signer,
		oldLine: strings.TrimSpace(string(line)),
		store:   &rotation.Store{Dir: filepath.Join(home, "rossh-data", "jobs")},
		prompts: map[string]int{},
	}
}

func (e *e2e) knownHosts() string { return filepath.Join(e.sshDir, "known_hosts") }
func (e *e2e) configPath() string { return filepath.Join(e.sshDir, "config") }

// addHost registers srv as alias, reached through jump if it is not nil.
func (e *e2e) addHost(alias string, srv *SSHD, jump *e2eHost) *e2eHost {
	h := &e2eHost{alias: alias, srv: srv, jump: jump}
	e.hosts = append(e.hosts, h)
	return h
}

// writeConfig writes ~/.ssh/config and ~/.ssh/known_hosts for the hosts
// added so far. Every host uses the key being rotated, by absolute path.
func (e *e2e) writeConfig(t *testing.T) {
	t.Helper()
	var cfg, kh strings.Builder
	for _, h := range e.hosts {
		fmt.Fprintf(&cfg, "Host %s\n  HostName %s\n  Port %d\n  User %s\n  IdentityFile %s\n  IdentitiesOnly yes\n  IdentityAgent none\n",
			h.alias, h.srv.Host, h.srv.Port, SSHUser, e.keyPath)
		if h.jump != nil {
			fmt.Fprintf(&cfg, "  ProxyJump %s\n", h.jump.alias)
		}
		cfg.WriteString("\n")
		kh.WriteString(h.srv.KnownHostsLine() + "\n")
	}
	if err := os.WriteFile(e.configPath(), []byte(cfg.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.knownHosts(), []byte(kh.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// keyring returns an empty keyring, as a freshly started rossh has, that
// answers passphrase prompts with e.passphrase and counts them.
func (e *e2e) keyring() *keys.Keyring {
	return keys.NewKeyring(func(_ context.Context, path string, attempt int) ([]byte, error) {
		e.mu.Lock()
		e.prompts[path]++
		e.mu.Unlock()
		if e.passphrase == "" || attempt > 1 {
			return nil, errors.New("no passphrase")
		}
		return []byte(e.passphrase), nil
	})
}

// engine wires an engine the way the app does: the inventory comes from
// ~/.ssh/config, and host keys are checked against ~/.ssh/known_hosts
// (unknown hosts are rejected). No ssh-agent is used.
func (e *e2e) engine(t *testing.T, kr *keys.Keyring) *rotation.Engine {
	t.Helper()
	cfg, err := sshconfig.Load(e.configPath())
	if err != nil {
		t.Fatal(err)
	}
	inv := &inventory.Inventory{Config: cfg}
	d := &sshclient.Dialer{
		Keyring:  kr,
		HostKeys: &hostkeys.Verifier{Files: []string{e.knownHosts()}},
		Resolver: inv,
		Timeout:  20 * time.Second,
	}
	return &rotation.Engine{
		Store:         e.store,
		Connector:     &rotation.SSHConnector{Inventory: inv, Dialer: d},
		Keyring:       kr,
		Hosts:         inv.Hosts,
		Workers:       rotation.DefaultWorkers,
		Now:           func() time.Time { return e2eNow },
		SSHDir:        e.sshDir,
		SSHConfigPath: e.configPath(),
	}
}

// start rotates the key on hosts and returns the job.
func (e *e2e) start(t *testing.T, eng *rotation.Engine, hosts ...*e2eHost) *rotation.Job {
	t.Helper()
	ids := make([]string, len(hosts))
	for i, h := range hosts {
		ids[i] = h.id()
	}
	job, err := eng.Start(context.Background(), rotation.StartRequest{KeyPath: e.keyPath, HostIDs: ids, Passphrase: e.passphrase})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return job
}

func (e *e2e) load(t *testing.T, id string) *rotation.Job {
	t.Helper()
	job, err := e.store.Load(id)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// signerAt loads the key at path, decrypting it with pass.
func signerAt(t *testing.T, path, pass string) ssh.Signer {
	t.Helper()
	s, err := keys.LoadSigner(path, []byte(pass))
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	return s
}

func fingerprint(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

// login logs in to h on a brand-new connection that offers signer and
// nothing else, using a dialer that shares nothing with the engine, then
// runs hostname and checks that it ran on h's container. A jump host is
// passed with hopKeys, so that only the final host's verdict is measured.
func (e *e2e) login(t *testing.T, h *e2eHost, signer ssh.Signer, hopKeys ...ssh.Signer) error {
	t.Helper()
	d := &sshclient.Dialer{
		Keyring:  keys.NewKeyring(nil),
		HostKeys: &hostkeys.Verifier{Files: []string{e.knownHosts()}},
		Timeout:  20 * time.Second,
	}
	hc := sshconfig.HostConfig{Alias: h.alias, HostName: h.srv.Host, Port: h.srv.Port, User: SSHUser, IdentityAgent: "none"}
	if h.jump != nil {
		j := h.jump
		hc.ProxyJump = []string{j.alias}
		jc := sshconfig.HostConfig{Alias: j.alias, HostName: j.srv.Host, Port: j.srv.Port, User: SSHUser, IdentityAgent: "none"}
		d.Resolver = resolverFunc(func(string) sshconfig.HostConfig { return jc })
		d.Extra = hopKeys
	}
	conn, err := d.Dial(context.Background(), hc, sshclient.AuthMode{Only: signer})
	if err != nil {
		return err
	}
	defer conn.Close()
	if got, want := conn.AuthedWith, fingerprint(signer); got != want {
		t.Fatalf("%s: login authenticated by %q, want %q", h.alias, got, want)
	}
	assertRanOn(t, h, conn)
	return nil
}

// assertRanOn checks that a command run over conn runs on h's container.
func assertRanOn(t *testing.T, h *e2eHost, conn *sshclient.Conn) {
	t.Helper()
	out := run(t, conn, "hostname")
	lines := strings.Split(out, "\n") // a noisy shell prints a banner first
	want := strings.TrimSpace(h.srv.Exec(t, "hostname"))
	if got := lines[len(lines)-1]; got != want {
		t.Fatalf("%s: session ran on %q, want %q", h.alias, got, want)
	}
}

func (e *e2e) assertLogin(t *testing.T, h *e2eHost, signer ssh.Signer, what string, hopKeys ...ssh.Signer) {
	t.Helper()
	if err := e.login(t, h, signer, hopKeys...); err != nil {
		t.Fatalf("%s: login with %s alone failed: %v", h.alias, what, err)
	}
}

// assertRejected checks that h refuses signer: the login fails at
// authentication on h itself, not earlier and not at a jump host.
func (e *e2e) assertRejected(t *testing.T, h *e2eHost, signer ssh.Signer, what string, hopKeys ...ssh.Signer) {
	t.Helper()
	err := e.login(t, h, signer, hopKeys...)
	switch {
	case err == nil:
		t.Fatalf("%s: login with %s alone succeeded; the host must no longer accept it", h.alias, what)
	case !strings.Contains(err.Error(), "unable to authenticate") || strings.Contains(err.Error(), "jump host"):
		t.Fatalf("%s: login with %s failed for another reason than the key being refused: %v", h.alias, what, err)
	}
}

// assertDefaultLogin logs in to h the way plain ssh would after the
// rotation: resolved from ~/.ssh/config with its identity file only, on a
// fresh dialer without extra keys. It checks that wantFP authenticated.
func (e *e2e) assertDefaultLogin(t *testing.T, h *e2eHost, wantFP string) {
	t.Helper()
	cfg, err := sshconfig.Load(e.configPath())
	if err != nil {
		t.Fatal(err)
	}
	inv := &inventory.Inventory{Config: cfg}
	d := &sshclient.Dialer{
		Keyring:  keys.NewKeyring(func(context.Context, string, int) ([]byte, error) { return []byte(e.passphrase), nil }),
		HostKeys: &hostkeys.Verifier{Files: []string{e.knownHosts()}},
		Resolver: inv,
		Timeout:  20 * time.Second,
	}
	conn, err := d.Dial(context.Background(), inv.Resolve(h.alias), sshclient.AuthMode{})
	if err != nil {
		t.Fatalf("%s: login through ~/.ssh/config failed: %v", h.alias, err)
	}
	defer conn.Close()
	if conn.AuthedWith != wantFP {
		t.Fatalf("%s: login through ~/.ssh/config authenticated by %q, want %q", h.alias, conn.AuthedWith, wantFP)
	}
	assertRanOn(t, h, conn)
}

// assertHostState checks the recorded outcome of h in job.
func assertHostState(t *testing.T, job *rotation.Job, h *e2eHost, want rotation.HostState) rotation.HostJob {
	t.Helper()
	for _, hj := range job.Hosts {
		if hj.HostID == h.id() {
			if hj.State != want {
				t.Fatalf("%s: state %s (error %q), want %s", h.alias, hj.State, hj.Error, want)
			}
			return hj
		}
	}
	t.Fatalf("%s is not part of job %s", h.alias, job.ID)
	return rotation.HostJob{}
}

// assertAuthorizedKeys checks the exact bytes of h's authorized_keys.
func assertAuthorizedKeys(t *testing.T, h *e2eHost, want string) {
	t.Helper()
	if got := string(h.srv.ReadAuthorizedKeys(t)); got != want {
		t.Fatalf("%s: authorized_keys =\n%q\nwant\n%q", h.alias, got, want)
	}
}

// replaceOnce replaces the single occurrence of old in s.
func replaceOnce(t *testing.T, s, old, new string) string {
	t.Helper()
	if n := strings.Count(s, old); n != 1 {
		t.Fatalf("%q occurs %d times in %q", old, n, s)
	}
	return strings.Replace(s, old, new, 1)
}

// newLine is the line rossh must write for the new key: the old line's
// options, the new public key and the old comment with the rossh suffix.
func newLine(t *testing.T, job *rotation.Job, options string) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(job.NewAuthorizedLine))
	if err != nil {
		t.Fatal(err)
	}
	if fp := ssh.FingerprintSHA256(pub); fp != job.NewFingerprint {
		t.Fatalf("job's new line has fingerprint %s, want %s", fp, job.NewFingerprint)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + e2eNewComment
	if options != "" {
		line = options + " " + line
	}
	return line
}

// assertLocalKey checks that the private key at path, and its .pub, are
// the key with fingerprint fp, and that the private key has mode 0600.
func assertLocalKey(t *testing.T, path, pass, fp string) {
	t.Helper()
	if got := fingerprint(signerAt(t, path, pass)); got != fp {
		t.Fatalf("%s holds %s, want %s", path, got, fp)
	}
	pubData, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		t.Fatalf("%s.pub: %v", path, err)
	}
	if got := ssh.FingerprintSHA256(pub); got != fp {
		t.Fatalf("%s.pub holds %s, want %s", path, got, fp)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("%s has mode %v, want 0600", path, fi.Mode().Perm())
	}
}

func assertGone(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still exists (err %v)", p, err)
		}
	}
}

// tryExec runs cmd as root in srv's container and reports failures as an
// error, so that it can be called from engine callbacks, which do not run
// on the test goroutine.
func tryExec(srv *SSHD, cmd string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code, r, err := srv.container.Exec(ctx, []string{"sh", "-c", cmd}, tcexec.Multiplexed())
	if err != nil {
		return err
	}
	out, _ := io.ReadAll(r)
	if code != 0 {
		return fmt.Errorf("%q: exit code %d: %s", cmd, code, out)
	}
	return nil
}

// assertAliceCannotCreate checks, as alice herself, that she cannot create
// files in ~/.ssh.
func assertAliceCannotCreate(t *testing.T, srv *SSHD) {
	t.Helper()
	out := srv.Exec(t, "if su -s /bin/sh "+SSHUser+" -c 'touch "+aliceSSH+"/.probe' 2>/dev/null; then echo writable; rm -f "+aliceSSH+"/.probe; else echo read-only; fi")
	if strings.TrimSpace(out) != "read-only" {
		t.Fatalf("alice can still create files in ~/.ssh (%q); the scenario is not set up", out)
	}
}

// TestE2ERotateTwoHostsAndFinalize rotates the key on two hosts and
// finalises: each authorized_keys holds the new line in place of the old
// one and nothing else changed, the new key is the live local key, and only
// it logs in. Cleaning up backups and deleting the archived key then work.
func TestE2ERotateTwoHostsAndFinalize(t *testing.T) {
	e := newE2E(t)
	colleague := newUserKey(t, "colleague")
	const opts = `no-port-forwarding,from="*"`
	webOrig := "# team keys\n" + colleague.line + "\n\n" + opts + " " + e.oldLine + "\n# end\n"
	dbOrig := e.oldLine // no final newline
	web := e.addHost("web", StartSSHD(t, SSHDOptions{AuthorizedKeys: webOrig}), nil)
	db := e.addHost("db", StartSSHD(t, SSHDOptions{AuthorizedKeys: dbOrig}), nil)
	e.writeConfig(t)
	eng := e.engine(t, e.keyring())

	job := e.start(t, eng, web, db)
	if job.State != rotation.JobAwaitingFinalize {
		t.Fatalf("job state %s, want %s", job.State, rotation.JobAwaitingFinalize)
	}
	wantWeb := replaceOnce(t, webOrig, opts+" "+e.oldLine, newLine(t, job, opts))
	wantDB := replaceOnce(t, dbOrig, e.oldLine, newLine(t, job, ""))
	for _, c := range []struct {
		h          *e2eHost
		orig, want string
	}{{web, webOrig, wantWeb}, {db, dbOrig, wantDB}} {
		hj := assertHostState(t, job, c.h, rotation.HostDone)
		if hj.BackupPath != ".ssh/"+e2eBackup {
			t.Fatalf("%s: backup %q", c.h.alias, hj.BackupPath)
		}
		assertAuthorizedKeys(t, c.h, c.want)
		if got := string(c.h.srv.readFile(t, aliceSSH+"/"+e2eBackup)); got != c.orig {
			t.Fatalf("%s: backup holds %q, want the original %q", c.h.alias, got, c.orig)
		}
		if got := listSSHDir(t, c.h.srv); got != "authorized_keys\n"+e2eBackup {
			t.Fatalf("%s: ~/.ssh contains %q", c.h.alias, got)
		}
	}

	// Before finalisation the live key is still the old one; the staged
	// key is the only one the hosts accept.
	staged := signerAt(t, job.StagedPath, "")
	assertLocalKey(t, e.keyPath, "", fingerprint(e.old))
	for _, h := range []*e2eHost{web, db} {
		e.assertLogin(t, h, staged, "the staged new key")
		e.assertRejected(t, h, e.old, "the old key")
	}

	if err := eng.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	job = e.load(t, job.ID)
	if job.State != rotation.JobFinalized || job.Finalize.Forced {
		t.Fatalf("job state %s, forced %v", job.State, job.Finalize.Forced)
	}
	assertLocalKey(t, e.keyPath, "", job.NewFingerprint)
	archived := filepath.Join(job.Finalize.ArchiveDir, "id_ed25519")
	if want := filepath.Join(e.sshDir, "rossh-archive", "20261208T101500Z"); job.Finalize.ArchiveDir != want {
		t.Fatalf("archive %q, want %q", job.Finalize.ArchiveDir, want)
	}
	assertLocalKey(t, archived, "", fingerprint(e.old))
	assertGone(t, job.StagedPath, job.StagedPath+".pub")

	live := signerAt(t, e.keyPath, "")
	oldArchived := signerAt(t, archived, "")
	for _, h := range []*e2eHost{web, db} {
		e.assertLogin(t, h, live, "the live key")
		e.assertRejected(t, h, oldArchived, "the archived old key")
		e.assertDefaultLogin(t, h, job.NewFingerprint)
	}
	assertAuthorizedKeys(t, web, wantWeb)
	assertAuthorizedKeys(t, db, wantDB)
	// The colleague's key in the same file still works.
	if err := e.login(t, web, colleague.signer); err != nil {
		t.Fatalf("web: the colleague's key no longer logs in: %v", err)
	}

	if err := eng.CleanupBackups(context.Background(), job.ID); err != nil {
		t.Fatalf("CleanupBackups: %v", err)
	}
	for _, c := range []struct {
		h    *e2eHost
		want string
	}{{web, wantWeb}, {db, wantDB}} {
		if got := listSSHDir(t, c.h.srv); got != "authorized_keys" {
			t.Fatalf("%s: ~/.ssh contains %q after cleanup", c.h.alias, got)
		}
		assertAuthorizedKeys(t, c.h, c.want)
	}

	if err := eng.DeleteArchivedKey(job.ID); err != nil {
		t.Fatalf("DeleteArchivedKey: %v", err)
	}
	assertGone(t, job.Finalize.ArchiveDir)
	for _, h := range []*e2eHost{web, db} {
		e.assertLogin(t, h, live, "the live key")
	}
}

// TestE2ERotateThroughBastionAlsoRotatingBastion rotates a jump host and a
// host behind it in one job. The bastion runs first and is finished before
// the target starts, so every connection to the target goes through a
// bastion that no longer accepts the old key: the staged key has to carry
// the jump.
func TestE2ERotateThroughBastionAlsoRotatingBastion(t *testing.T) {
	e := newE2E(t)
	b, tg := StartBastionPair(t, SSHDOptions{AuthorizedKeys: e.oldLine + "\n"})
	bastion := e.addHost("bastion", b, nil)
	target := e.addHost("target", tg, bastion)
	e.writeConfig(t)
	eng := e.engine(t, e.keyring())
	eng.Workers = 1

	var order []string
	eng.OnEvent = func(ev rotation.Event) {
		for _, h := range ev.Job.Hosts {
			if h.State == rotation.HostDone && !contains(order, h.Alias) {
				order = append(order, h.Alias)
			}
		}
	}
	job := e.start(t, eng, bastion, target)
	if strings.Join(order, ",") != "bastion,target" {
		t.Fatalf("hosts finished in order %v, want bastion first", order)
	}
	want := newLine(t, job, "") + "\n"
	for _, h := range []*e2eHost{bastion, target} {
		assertHostState(t, job, h, rotation.HostDone)
		assertAuthorizedKeys(t, h, want)
	}

	if err := eng.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	job = e.load(t, job.ID)
	assertLocalKey(t, e.keyPath, "", job.NewFingerprint)
	live := signerAt(t, e.keyPath, "")
	both := []ssh.Signer{e.old, live}

	e.assertLogin(t, bastion, live, "the live key")
	e.assertRejected(t, bastion, e.old, "the old key")
	e.assertLogin(t, target, live, "the live key", both...)
	e.assertRejected(t, target, e.old, "the old key", both...)
	// Plain ssh through ~/.ssh/config: the jump and the target both
	// accept the live key.
	e.assertDefaultLogin(t, bastion, job.NewFingerprint)
	e.assertDefaultLogin(t, target, job.NewFingerprint)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestE2EKillMidJobThenResume stops a job right after the first host got
// the new key, as a crash would, then resumes it from the job file with a
// new engine and an empty keyring. The new key is encrypted, so resuming
// must ask for its passphrase. Each host accepts the old key while the job
// is interrupted, and the resumed job finishes every host.
func TestE2EKillMidJobThenResume(t *testing.T) {
	e := newE2E(t)
	e.passphrase = "correct horse battery staple"
	orig := "# keys\n" + e.oldLine + "\n"
	first := e.addHost("first", StartSSHD(t, SSHDOptions{AuthorizedKeys: orig}), nil)
	second := e.addHost("second", StartSSHD(t, SSHDOptions{AuthorizedKeys: orig}), nil)
	e.writeConfig(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := e.engine(t, e.keyring())
	eng.Workers = 1 // the first host is the only one started when the job stops
	killedAt := ""
	eng.OnEvent = func(ev rotation.Event) {
		for _, h := range ev.Job.Hosts {
			if h.State == rotation.HostNewAdded && killedAt == "" {
				killedAt = h.Alias
				cancel()
			}
		}
	}
	job, err := eng.Start(ctx, rotation.StartRequest{
		KeyPath: e.keyPath, HostIDs: []string{first.id(), second.id()}, Passphrase: e.passphrase,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Start: err = %v, want context.Canceled", err)
	}
	if killedAt != first.alias {
		t.Fatalf("stopped at %q, want %q", killedAt, first.alias)
	}

	// The job file is all that is left of the stopped run.
	job = e.load(t, job.ID)
	if job.State != rotation.JobRunning {
		t.Fatalf("job state %s, want %s", job.State, rotation.JobRunning)
	}
	hj := assertHostState(t, job, first, rotation.HostNewAdded)
	if !strings.Contains(hj.Error, "interrupted") {
		t.Fatalf("first: error %q, want an interruption", hj.Error)
	}
	assertHostState(t, job, second, rotation.HostPending)
	nl := newLine(t, job, "")
	assertAuthorizedKeys(t, first, replaceOnce(t, orig, e.oldLine+"\n", e.oldLine+"\n"+nl+"\n"))
	assertAuthorizedKeys(t, second, orig)
	if got := listSSHDir(t, second.srv); got != "authorized_keys" {
		t.Fatalf("second: ~/.ssh contains %q; the host was touched", got)
	}
	if _, err := keys.LoadSigner(job.StagedPath, nil); !errors.Is(err, keys.ErrPassphraseRequired) {
		t.Fatalf("staged key loads without a passphrase (err %v); it must be encrypted", err)
	}
	staged := signerAt(t, job.StagedPath, e.passphrase)
	for _, h := range []*e2eHost{first, second} {
		e.assertLogin(t, h, e.old, "the old key")
	}
	e.assertLogin(t, first, staged, "the staged new key")
	e.assertRejected(t, second, staged, "the staged new key")

	// A new process: new engine, empty keyring, same job store.
	eng = e.engine(t, e.keyring())
	if err := eng.Resume(context.Background(), job.ID); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if n := e.prompts[job.StagedPath]; n != 1 {
		t.Fatalf("asked for the staged key's passphrase %d times, want 1", n)
	}
	job = e.load(t, job.ID)
	if job.State != rotation.JobAwaitingFinalize {
		t.Fatalf("job state %s after resume, want %s", job.State, rotation.JobAwaitingFinalize)
	}
	want := replaceOnce(t, orig, e.oldLine, nl)
	for _, h := range []*e2eHost{first, second} {
		assertHostState(t, job, h, rotation.HostDone)
		assertAuthorizedKeys(t, h, want)
		// One backup per host, holding the original file.
		if got := listSSHDir(t, h.srv); got != "authorized_keys\n"+e2eBackup {
			t.Fatalf("%s: ~/.ssh contains %q", h.alias, got)
		}
		if got := string(h.srv.readFile(t, aliceSSH+"/"+e2eBackup)); got != orig {
			t.Fatalf("%s: backup holds %q, want the original", h.alias, got)
		}
		e.assertRejected(t, h, e.old, "the old key")
	}

	if err := eng.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	job = e.load(t, job.ID)
	assertLocalKey(t, e.keyPath, e.passphrase, job.NewFingerprint)
	live := signerAt(t, e.keyPath, e.passphrase)
	for _, h := range []*e2eHost{first, second} {
		e.assertLogin(t, h, live, "the live key")
		e.assertDefaultLogin(t, h, job.NewFingerprint)
	}
}

// TestE2EReadOnlyAuthorizedKeysFails makes alice's ~/.ssh read-only (her
// own directory, mode 0555), so creating any file in it fails in the
// operating system: either from the start, which stops the backup, or just
// after the backup, which stops the atomic write of the new key. The host
// must end failed with authorized_keys byte for byte as it was, and the old
// key must still log in.
func TestE2EReadOnlyAuthorizedKeysFails(t *testing.T) {
	transports(t, func(t *testing.T, transport string, opts SSHDOptions) {
		for _, afterBackup := range []bool{false, true} {
			name := "from the start"
			if afterBackup {
				name = "after the backup"
			}
			t.Run(name, func(t *testing.T) {
				e := newE2E(t)
				orig := "# keys\n" + e.oldLine + "\n"
				opts.AuthorizedKeys = orig
				h := e.addHost("ro", StartSSHD(t, opts), nil)
				e.writeConfig(t)
				eng := e.engine(t, e.keyring())

				lockDir := "chmod 555 " + aliceSSH
				var (
					locked   bool
					lockErr  error
					baseline string
				)
				if afterBackup {
					eng.OnEvent = func(ev rotation.Event) {
						if !locked && ev.Job.Hosts[0].State == rotation.HostBackedUp {
							locked, lockErr = true, tryExec(h.srv, lockDir)
						}
					}
				} else {
					h.srv.Exec(t, lockDir)
					assertAliceCannotCreate(t, h.srv)
					baseline = listSSHDir(t, h.srv)
				}

				job := e.start(t, eng, h)
				if afterBackup {
					if !locked || lockErr != nil {
						t.Fatalf("~/.ssh was not made read-only after the backup (locked %v): %v", locked, lockErr)
					}
					assertAliceCannotCreate(t, h.srv)
					baseline = "authorized_keys\n" + e2eBackup
					if opts.NoisyProfile {
						baseline = "authorized_keys\n" + e2eBackup + "\nenvironment"
					}
				}
				if job.State != rotation.JobAwaitingFinalize {
					t.Fatalf("job state %s", job.State)
				}
				hj := assertHostState(t, job, h, rotation.HostFailed)
				if !strings.Contains(strings.ToLower(hj.Error), "permission denied") {
					t.Fatalf("error %q does not report the denied write", hj.Error)
				}
				if afterBackup {
					// The failure is the write of the new key, not the backup.
					if hj.BackupPath != ".ssh/"+e2eBackup || !strings.Contains(hj.Error, "add the new key") {
						t.Fatalf("backup %q, error %q: want a backup and a failed add", hj.BackupPath, hj.Error)
					}
				} else if hj.BackupPath != "" || !strings.Contains(hj.Error, "back up") {
					t.Fatalf("backup %q, error %q: want a failed backup", hj.BackupPath, hj.Error)
				}

				assertAuthorizedKeys(t, h, orig)
				if got := modeOwner(statFile(t, h.srv, aliceSSH+"/authorized_keys")); got != "600 alice:alice" {
					t.Fatalf("authorized_keys stat = %s", got)
				}
				if got := listSSHDir(t, h.srv); got != baseline {
					t.Fatalf("~/.ssh contains %q, want %q (no temporary files left)", got, baseline)
				}
				e.assertLogin(t, h, e.old, "the old key")
				e.assertRejected(t, h, signerAt(t, job.StagedPath, ""), "the new key")

				if err := eng.Finalize(context.Background(), job.ID, false); !errors.Is(err, rotation.ErrNotAllHostsDone) {
					t.Fatalf("Finalize: err = %v, want ErrNotAllHostsDone", err)
				}
				assertLocalKey(t, e.keyPath, "", fingerprint(e.old))
			})
		}
	})
}

// TestE2ESymlinkUnsupported rotates a host whose authorized_keys is a
// symlink together with a normal host. The symlinked host is unsupported
// and nothing on it is written; finalising needs force, keeps the old key
// in the archive, and the archived key still logs in to that host.
func TestE2ESymlinkUnsupported(t *testing.T) {
	e := newE2E(t)
	orig := e.oldLine + "\n"
	plain := e.addHost("plain", StartSSHD(t, SSHDOptions{AuthorizedKeys: orig}), nil)
	linked := e.addHost("linked", StartSSHD(t, SSHDOptions{AuthorizedKeys: orig}), nil)
	e.writeConfig(t)
	ak := aliceSSH + "/authorized_keys"
	realKeys := "/home/" + SSHUser + "/real_keys"
	linked.srv.Exec(t, "mv "+ak+" "+realKeys+" && ln -s "+realKeys+" "+ak+" && chown -h alice:alice "+ak)
	// sshd follows the link: the old key logs in before the rotation.
	e.assertLogin(t, linked, e.old, "the old key")
	baseline := listSSHDir(t, linked.srv)
	eng := e.engine(t, e.keyring())

	job := e.start(t, eng, plain, linked)
	assertHostState(t, job, plain, rotation.HostDone)
	hj := assertHostState(t, job, linked, rotation.HostUnsupported)
	if !strings.Contains(hj.Error, "symlink") || hj.BackupPath != "" || hj.NewLine != "" {
		t.Fatalf("linked: error %q, backup %q, new line %q", hj.Error, hj.BackupPath, hj.NewLine)
	}
	assertUntouchedLink := func() {
		t.Helper()
		if got := strings.TrimSpace(linked.srv.Exec(t, "readlink "+ak)); got != realKeys {
			t.Fatalf("linked: the symlink points to %q", got)
		}
		if got := string(linked.srv.readFile(t, realKeys)); got != orig {
			t.Fatalf("linked: the link target holds %q, want %q", got, orig)
		}
		if got := listSSHDir(t, linked.srv); got != baseline {
			t.Fatalf("linked: ~/.ssh contains %q, want %q", got, baseline)
		}
	}
	assertUntouchedLink()

	err := eng.Finalize(context.Background(), job.ID, false)
	if !errors.Is(err, rotation.ErrNotAllHostsDone) || !strings.Contains(err.Error(), "linked") {
		t.Fatalf("Finalize: err = %v, want ErrNotAllHostsDone naming linked", err)
	}
	if err := eng.Finalize(context.Background(), job.ID, true); err != nil {
		t.Fatalf("Finalize(force): %v", err)
	}
	job = e.load(t, job.ID)
	if got := strings.Join(job.Finalize.ForcedHosts, ","); got != linked.id() {
		t.Fatalf("forced hosts %q, want %q", got, linked.id())
	}
	// The archive is the only key linked accepts, so it cannot be deleted.
	if err := eng.DeleteArchivedKey(job.ID); err == nil || !strings.Contains(err.Error(), "linked") {
		t.Fatalf("DeleteArchivedKey: err = %v, want a refusal naming linked", err)
	}
	archived := filepath.Join(job.Finalize.ArchiveDir, "id_ed25519")
	assertLocalKey(t, archived, "", fingerprint(e.old))

	live := signerAt(t, e.keyPath, "")
	oldArchived := signerAt(t, archived, "")
	e.assertLogin(t, plain, live, "the live key")
	e.assertRejected(t, plain, oldArchived, "the archived old key")
	e.assertLogin(t, linked, oldArchived, "the archived old key")
	e.assertRejected(t, linked, live, "the live key")
	assertUntouchedLink()
}

// TestE2EForeignOwnerUnsupported rotates a host whose authorized_keys
// belongs to root. rossh refuses to replace it: the host is unsupported,
// nothing is written, and the old key still logs in.
func TestE2EForeignOwnerUnsupported(t *testing.T) {
	transports(t, func(t *testing.T, transport string, opts SSHDOptions) {
		e := newE2E(t)
		orig := e.oldLine + "\n"
		opts.AuthorizedKeys = orig
		h := e.addHost("rooted", StartSSHD(t, opts), nil)
		e.writeConfig(t)
		ak := aliceSSH + "/authorized_keys"
		h.srv.Exec(t, "chown root:root "+ak+" && chmod 644 "+ak)
		baseline := listSSHDir(t, h.srv)
		eng := e.engine(t, e.keyring())

		job := e.start(t, eng, h)
		hj := assertHostState(t, job, h, rotation.HostUnsupported)
		if !strings.Contains(hj.Error, "owned by another user") || hj.NewLine != "" {
			t.Fatalf("error %q, new line %q", hj.Error, hj.NewLine)
		}
		assertAuthorizedKeys(t, h, orig)
		if got := modeOwner(statFile(t, h.srv, ak)); got != "644 root:root" {
			t.Fatalf("authorized_keys stat = %s", got)
		}
		if got := listSSHDir(t, h.srv); got != baseline {
			t.Fatalf("~/.ssh contains %q, want %q", got, baseline)
		}
		e.assertLogin(t, h, e.old, "the old key")
		e.assertRejected(t, h, signerAt(t, job.StagedPath, ""), "the new key")
	})
}

// TestE2ENoSFTPNoisyShell rotates a host without SFTP whose login shell
// prints a banner before every command, so the shell fallback does the
// work. The file has CRLF line endings, a comment that looks like the
// banner and no final newline; every byte but the key line survives, and
// the mode is kept.
func TestE2ENoSFTPNoisyShell(t *testing.T) {
	e := newE2E(t)
	colleague := newUserKey(t, "colleague")
	orig := "# Welcome!\r\n" + colleague.line + "\r\n" + e.oldLine + "\r\n\r\n# last line without newline"
	h := e.addHost("noisy", StartSSHD(t, SSHDOptions{AuthorizedKeys: orig, DisableSFTP: true, NoisyProfile: true}), nil)
	e.writeConfig(t)
	if out := h.srv.Exec(t, "grep -c '^Subsystem' /etc/ssh/sshd_config || true"); strings.TrimSpace(out) != "0" {
		t.Fatalf("sftp subsystem configured: %q", out)
	}
	ak := aliceSSH + "/authorized_keys"
	h.srv.Exec(t, "chmod 640 "+ak)
	eng := e.engine(t, e.keyring())

	job := e.start(t, eng, h)
	assertHostState(t, job, h, rotation.HostDone)
	want := replaceOnce(t, orig, e.oldLine, newLine(t, job, ""))
	assertAuthorizedKeys(t, h, want)
	if got := modeOwner(statFile(t, h.srv, ak)); got != "640 alice:alice" {
		t.Fatalf("authorized_keys stat = %s", got)
	}
	if got := string(h.srv.readFile(t, aliceSSH+"/"+e2eBackup)); got != orig {
		t.Fatalf("backup holds %q, want the original", got)
	}
	if got := listSSHDir(t, h.srv); got != "authorized_keys\n"+e2eBackup+"\nenvironment" {
		t.Fatalf("~/.ssh contains %q", got)
	}

	if err := eng.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	job = e.load(t, job.ID)
	live := signerAt(t, e.keyPath, "")
	if fingerprint(live) != job.NewFingerprint {
		t.Fatalf("live key %s, want %s", fingerprint(live), job.NewFingerprint)
	}
	e.assertLogin(t, h, live, "the live key")
	e.assertRejected(t, h, e.old, "the old key")
	e.assertDefaultLogin(t, h, job.NewFingerprint)
	if err := e.login(t, h, colleague.signer); err != nil {
		t.Fatalf("the colleague's key no longer logs in: %v", err)
	}
	assertAuthorizedKeys(t, h, want)
}

// TestE2ERevertJob finalises a rotation of two hosts, adds a key to one
// file by hand, rolls one host back (after finalisation it keeps the new
// key, so both keys log in), then reverts the whole job. Each file ends up
// exactly as before the job plus the line added by hand, the old key is
// the live local key again, and only it logs in.
func TestE2ERevertJob(t *testing.T) {
	e := newE2E(t)
	colleague := newUserKey(t, "colleague")
	webOrig := "# web\n" + e.oldLine + "\n" + "# footer\n"
	dbOrig := e.oldLine + "\n"
	web := e.addHost("web", StartSSHD(t, SSHDOptions{AuthorizedKeys: webOrig}), nil)
	db := e.addHost("db", StartSSHD(t, SSHDOptions{AuthorizedKeys: dbOrig}), nil)
	e.writeConfig(t)
	eng := e.engine(t, e.keyring())

	job := e.start(t, eng, web, db)
	assertHostState(t, job, web, rotation.HostDone)
	assertHostState(t, job, db, rotation.HostDone)
	if err := eng.Finalize(context.Background(), job.ID, false); err != nil {
		t.Fatalf("Finalize: %v", err)
	}
	job = e.load(t, job.ID)
	nl := newLine(t, job, "")
	newKey := signerAt(t, e.keyPath, "")
	if fingerprint(newKey) != job.NewFingerprint {
		t.Fatal("the live key is not the new key after finalisation")
	}

	// A colleague's key is added to web after the job ran.
	web.srv.Exec(t, "printf '%s\\n' '"+colleague.line+"' >> "+aliceSSH+"/authorized_keys")
	assertAuthorizedKeys(t, web, replaceOnce(t, webOrig, e.oldLine, nl)+colleague.line+"\n")

	// Rolling db back after finalisation puts the old line back in its
	// place and keeps the new one.
	if err := eng.RollbackHost(context.Background(), job.ID, db.id()); err != nil {
		t.Fatalf("RollbackHost: %v", err)
	}
	job = e.load(t, job.ID)
	if hj := assertHostState(t, job, db, rotation.HostRolledBack); !hj.KeptNewKey {
		t.Fatal("db: rollback after finalisation did not keep the proven new key")
	}
	assertAuthorizedKeys(t, db, e.oldLine+"\n"+nl+"\n")
	archived := filepath.Join(job.Finalize.ArchiveDir, "id_ed25519")
	oldArchived := signerAt(t, archived, "")
	e.assertLogin(t, db, oldArchived, "the archived old key")
	e.assertLogin(t, db, newKey, "the live key")

	if err := eng.RevertJob(context.Background(), job.ID); err != nil {
		t.Fatalf("RevertJob: %v", err)
	}
	job = e.load(t, job.ID)
	if job.State != rotation.JobReverted {
		t.Fatalf("job state %s, want %s", job.State, rotation.JobReverted)
	}
	assertAuthorizedKeys(t, web, webOrig+colleague.line+"\n")
	assertAuthorizedKeys(t, db, dbOrig)

	// Locally the old key is back at its path and the new key is set aside.
	assertLocalKey(t, e.keyPath, "", fingerprint(e.old))
	if job.RevertedKeyDir == "" {
		t.Fatal("the job does not record where the new key went")
	}
	assertLocalKey(t, filepath.Join(job.RevertedKeyDir, "id_ed25519"), "", job.NewFingerprint)

	restored := signerAt(t, e.keyPath, "")
	for _, h := range []*e2eHost{web, db} {
		e.assertLogin(t, h, restored, "the restored old key")
		e.assertRejected(t, h, newKey, "the reverted new key")
		e.assertDefaultLogin(t, h, fingerprint(e.old))
	}
	if err := e.login(t, web, colleague.signer); err != nil {
		t.Fatalf("web: the key added by hand no longer logs in: %v", err)
	}
}
