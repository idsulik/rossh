package sshclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshconfig"
)

const srvAddr = "srv.test:22"

func srvHost(ids ...identity) sshconfig.HostConfig {
	h := sshconfig.HostConfig{Alias: "srv", HostName: "srv.test", Port: 22, User: "alice"}
	for _, id := range ids {
		h.IdentityFiles = append(h.IdentityFiles, id.path)
	}
	return h
}

func newDialer(knownHosts string) *Dialer {
	return &Dialer{
		Keyring:  keys.NewKeyring(nil),
		HostKeys: &hostkeys.Verifier{Files: []string{knownHosts}},
		Timeout:  5 * time.Second,
	}
}

// mustPing checks that conn is a live, authenticated SSH connection.
func mustPing(t *testing.T, conn *Conn) {
	t.Helper()
	if _, _, err := conn.Client.SendRequest("ping@rossh.test", true, nil); err != nil {
		t.Fatalf("connection not usable: %v", err)
	}
}

func TestOnlyModeUsesSingleSigner(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	b := newIdentity(t, dir, "id_b")
	srv := newTestServer(t, b.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	d.Extra = []ssh.Signer{b.signer}
	// The host lists both identities; Only must ignore them and Extra.
	h := srvHost(a, b)

	if conn, err := d.Dial(context.Background(), h, AuthMode{Only: a.signer}); err == nil {
		conn.Close()
		t.Fatal("Only(A) authenticated, but the server accepts only B")
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{a.fp()}) {
		t.Fatalf("Only(A) offered %q, want only %q", got, a.fp())
	}

	conn, err := d.Dial(context.Background(), h, AuthMode{Only: b.signer})
	if err != nil {
		t.Fatalf("Only(B): %v", err)
	}
	defer conn.Close()
	mustPing(t, conn)
	if conn.AuthedWith != b.fp() {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, b.fp())
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{a.fp(), b.fp()}) {
		t.Fatalf("offered %q", got)
	}
}

func TestFullChainReportsAuthedKey(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	b := newIdentity(t, dir, "id_b")
	srv := newTestServer(t, b.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	conn, err := d.Dial(context.Background(), srvHost(a, b), AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	mustPing(t, conn)

	if conn.AuthedWith != b.fp() {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, b.fp())
	}
	if got := srv.authedKeys(); !slices.Equal(got, []string{b.fp()}) {
		t.Fatalf("server saw authentication with %q", got)
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{a.fp(), b.fp()}) {
		t.Fatalf("offered %q, want identity files in order", got)
	}
}

// Exclude keeps keys out of the offer to the final host, so a login proves
// that another key works.
func TestExcludeSkipsKeys(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	b := newIdentity(t, dir, "id_b")
	srv := newTestServer(t, a.signer.PublicKey(), b.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	conn, err := d.Dial(context.Background(), srvHost(a, b), AuthMode{Exclude: []string{a.fp()}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedWith != b.fp() {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, b.fp())
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{b.fp()}) {
		t.Fatalf("offered %q, want only the key not excluded", got)
	}

	// Excluding every key leaves nothing to offer.
	if _, err := d.Dial(context.Background(), srvHost(a, b), AuthMode{Exclude: []string{a.fp(), b.fp()}}); err == nil || !strings.Contains(err.Error(), "besides the excluded") {
		t.Fatalf("all excluded: %v", err)
	}
}

func TestFullChainTriesExtraLast(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	staged := newEd25519Signer(t)
	srv := newTestServer(t, staged.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	d.Extra = []ssh.Signer{staged, a.signer} // a duplicates an identity file
	conn, err := d.Dial(context.Background(), srvHost(a), AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedWith != fp(staged) {
		t.Fatalf("AuthedWith = %q, want the Extra key %q", conn.AuthedWith, fp(staged))
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{a.fp(), fp(staged)}) {
		t.Fatalf("offered %q", got)
	}
}

func TestMissingAndUnusableIdentityFilesSkipped(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	// Encrypted, and the keyring has no way to ask for its passphrase.
	enc := writeIdentity(t, dir, "id_enc", keys.KeyEd25519, []byte("secret"))
	b := newIdentity(t, dir, "id_b")
	srv := newTestServer(t, b.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	h := srvHost(enc, b)
	h.IdentityFiles = append([]string{filepath.Join(dir, "id_missing")}, h.IdentityFiles...)
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedWith != b.fp() {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, b.fp())
	}
}

func TestAuthFailureNamesSkippedKeys(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	enc := writeIdentity(t, dir, "id_enc", keys.KeyEd25519, []byte("secret"))
	a := newIdentity(t, dir, "id_a")
	srv := newTestServer(t) // accepts nothing
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	_, err := d.Dial(context.Background(), srvHost(enc, a), AuthMode{})
	if err == nil {
		t.Fatal("expected an authentication error")
	}
	if !errors.Is(err, keys.ErrPassphraseRequired) || !strings.Contains(err.Error(), enc.path) {
		t.Fatalf("error should report the skipped encrypted key: %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks the passphrase: %v", err)
	}
}

func TestNoKeysAvailable(t *testing.T) {
	isolateAgent(t)
	srv := newTestServer(t)
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	h := srvHost()
	h.IdentityFiles = []string{filepath.Join(t.TempDir(), "id_ed25519")}
	if _, err := d.Dial(context.Background(), h, AuthMode{}); err == nil {
		t.Fatal("expected an error when no keys are available")
	}
	if len(net.dialed()) != 0 {
		t.Fatalf("dialed %q with no keys to offer", net.dialed())
	}
}

func TestRSAKeysSignWithSHA2(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	rsaID := writeIdentity(t, dir, "id_rsa", keys.KeyRSA, nil)
	rsaExtra := newRSASigner(t)
	srv := newTestServer(t, rsaID.signer.PublicKey(), rsaExtra.PublicKey())
	// Like current OpenSSH: SHA-1 RSA signatures are refused.
	srv.sigAlgs = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	conn, err := d.Dial(context.Background(), srvHost(rsaID), AuthMode{})
	if err != nil {
		t.Fatalf("RSA identity file: %v", err)
	}
	conn.Close()
	if conn.AuthedWith != rsaID.fp() {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, rsaID.fp())
	}

	conn, err = d.Dial(context.Background(), srvHost(), AuthMode{Only: rsaExtra})
	if err != nil {
		t.Fatalf("RSA Only signer: %v", err)
	}
	conn.Close()
	if conn.AuthedWith != fp(rsaExtra) {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, fp(rsaExtra))
	}
}

func TestProxyCommandUnsupported(t *testing.T) {
	isolateAgent(t)
	net := installNetwork(t)
	d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
	h := srvHost()
	h.ProxyCommand = "nc %h %p"
	h.IdentityFiles = nil

	_, err := d.Dial(context.Background(), h, AuthMode{Only: newEd25519Signer(t)})
	if !errors.Is(err, ErrProxyCommandUnsupported) {
		t.Fatalf("got %v, want ErrProxyCommandUnsupported", err)
	}
	if len(net.dialed()) != 0 {
		t.Fatalf("dialed %q despite ProxyCommand", net.dialed())
	}
}

func TestProxyCommandOnJumpHostUnsupported(t *testing.T) {
	isolateAgent(t)
	net := installNetwork(t)
	d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
	d.Resolver = mapResolver{"bastion": {Alias: "bastion", HostName: "bastion.test", Port: 22, ProxyCommand: "nc %h %p"}}
	h := srvHost()
	h.ProxyJump = []string{"bastion"}

	_, err := d.Dial(context.Background(), h, AuthMode{Only: newEd25519Signer(t)})
	if !errors.Is(err, ErrProxyCommandUnsupported) {
		t.Fatalf("got %v, want ErrProxyCommandUnsupported", err)
	}
	if len(net.dialed()) != 0 {
		t.Fatalf("dialed %q despite ProxyCommand", net.dialed())
	}
}

func TestDialRequiresHostKeyVerifier(t *testing.T) {
	isolateAgent(t)
	net := installNetwork(t)
	d := &Dialer{Keyring: keys.NewKeyring(nil), Timeout: time.Second}
	if _, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: newEd25519Signer(t)}); err == nil {
		t.Fatal("Dial without a host key verifier must fail")
	}
	if len(net.dialed()) != 0 {
		t.Fatalf("dialed %q without host key verification", net.dialed())
	}
}

func TestDialHostKeyMismatch(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": newEd25519Signer(t).PublicKey()}))
	d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		t.Error("prompted on a host key mismatch")
		return true, nil
	}
	_, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: user})
	if !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
	if got := srv.offeredKeys(); len(got) != 0 {
		t.Fatalf("offered user keys %q to a host with the wrong key", got)
	}
}

func TestDialUnknownHostRejected(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	kh := filepath.Join(t.TempDir(), "known_hosts")
	d := newDialer(kh)
	var prompted []string
	d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		prompted = append(prompted, host)
		return false, nil
	}
	_, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: user})
	if !errors.Is(err, hostkeys.ErrHostKeyRejected) {
		t.Fatalf("got %v, want ErrHostKeyRejected", err)
	}
	if !slices.Equal(prompted, []string{"srv.test"}) {
		t.Fatalf("prompted for %q", prompted)
	}
	if got := srv.offeredKeys(); len(got) != 0 {
		t.Fatalf("offered user keys %q to an untrusted host", got)
	}
	if _, err := os.Stat(kh); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("known_hosts written after rejection: %v", err)
	}
}

func TestUserKnownHostsFilesOverrideDefaults(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	// The default file has the wrong key; the host's own file is correct.
	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": newEd25519Signer(t).PublicKey()}))
	h := srvHost()
	h.UserKnownHostsFiles = []string{knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()})}
	conn, err := d.Dial(context.Background(), h, AuthMode{Only: user})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestHostKeyAlgorithmFollowsKnownHosts(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	// Like a typical OpenSSH server, it has ECDSA and RSA host keys besides
	// Ed25519. x/crypto prefers ECDSA and RSA by default, but only the
	// Ed25519 key is on file, so the dialer must ask for that one.
	srv.hostSigners = append(srv.hostSigners, newECDSASigner(t), newRSASigner(t))
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	conn, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: user})
	if err != nil {
		t.Fatalf("server has the known Ed25519 host key, but: %v", err)
	}
	conn.Close()
}

func TestUnknownHostOffersEd25519KeyFirst(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	srv.hostSigners = append(srv.hostSigners, newECDSASigner(t), newRSASigner(t))
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
	var shown string
	d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		shown = ssh.FingerprintSHA256(key)
		return true, nil
	}
	conn, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: user})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if want := ssh.FingerprintSHA256(srv.hostKey()); shown != want {
		t.Fatalf("user was asked to trust %s, want the Ed25519 host key %s", shown, want)
	}
}

func TestKnownKeyTypeNoLongerOfferedIsMismatch(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey()) // Ed25519 host key only
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": newRSASigner(t).PublicKey()}))
	_, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: user})
	if !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
}

func TestDialTimeout(t *testing.T) {
	isolateAgent(t)
	net := installNetwork(t)
	net.addSilent(srvAddr)

	d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
	d.Timeout = 200 * time.Millisecond
	start := time.Now()
	_, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: newEd25519Signer(t)})
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("got %v, want a timeout", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("timeout took %s", elapsed)
	}
}

func TestContextCancelAbortsDial(t *testing.T) {
	isolateAgent(t)
	net := installNetwork(t)
	net.addSilent(srvAddr)

	d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
	d.Timeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := d.Dial(ctx, srvHost(), AuthMode{Only: newEd25519Signer(t)})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
}

func TestTimeoutPausedWhileUserConfirmsHostKey(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	kh := filepath.Join(t.TempDir(), "known_hosts")
	d := newDialer(kh)
	d.Timeout = 200 * time.Millisecond
	d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		time.Sleep(600 * time.Millisecond) // the user reads the fingerprint
		return true, nil
	}
	conn, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: user})
	if err != nil {
		t.Fatalf("timeout fired while the user was deciding: %v", err)
	}
	conn.Close()
	data, err := os.ReadFile(kh)
	if err != nil || !strings.HasPrefix(string(data), "srv.test ") {
		t.Fatalf("trusted host not recorded: %q, %v", data, err)
	}
}

func TestProxyJumpVerifiesEachHop(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	jumpID := newIdentity(t, dir, "id_jump")
	user := newEd25519Signer(t)

	target := newTestServer(t, user.PublicKey())
	bastion := newTestServer(t, jumpID.signer.PublicKey())
	bastion.forward["srv.test:22"] = target
	net := installNetwork(t)
	net.add("bastion.test:2200", bastion)

	resolver := mapResolver{"bastion": {
		Alias: "bastion", HostName: "bastion.test", Port: 2200, User: "jump",
		IdentityFiles: []string{jumpID.path},
	}}
	h := srvHost()
	h.ProxyJump = []string{"bastion"}

	t.Run("unknown jump host is not trusted", func(t *testing.T) {
		d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": target.hostKey()}))
		d.Resolver = resolver
		var prompted []string
		d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
			prompted = append(prompted, host)
			return false, nil
		}
		_, err := d.Dial(context.Background(), h, AuthMode{Only: user})
		if !errors.Is(err, hostkeys.ErrHostKeyRejected) {
			t.Fatalf("got %v, want ErrHostKeyRejected", err)
		}
		if !slices.Equal(prompted, []string{"[bastion.test]:2200"}) {
			t.Fatalf("prompted for %q", prompted)
		}
		if got := bastion.forwardedTo(); len(got) != 0 {
			t.Fatalf("forwarded through an untrusted jump host: %q", got)
		}
	})

	t.Run("changed target key behind a known jump host", func(t *testing.T) {
		d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{
			"[bastion.test]:2200": bastion.hostKey(),
			"srv.test":            newEd25519Signer(t).PublicKey(),
		}))
		d.Resolver = resolver
		_, err := d.Dial(context.Background(), h, AuthMode{Only: user})
		if !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
			t.Fatalf("got %v, want ErrHostKeyMismatch", err)
		}
	})

	t.Run("both known", func(t *testing.T) {
		before := len(bastion.forwardedTo())
		d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{
			"[bastion.test]:2200": bastion.hostKey(),
			"srv.test":            target.hostKey(),
		}))
		d.Resolver = resolver
		conn, err := d.Dial(context.Background(), h, AuthMode{Only: user})
		if err != nil {
			t.Fatal(err)
		}
		mustPing(t, conn)
		if conn.AuthedWith != fp(user) {
			t.Fatalf("AuthedWith = %q, want the target's key %q", conn.AuthedWith, fp(user))
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := bastion.authedKeys(); !containsString(got, jumpID.fp()) {
			t.Fatalf("jump host authenticated with %q, want the full chain key %q", got, jumpID.fp())
		}
		if got := bastion.forwardedTo()[before:]; !slices.Equal(got, []string{"srv.test:22"}) {
			t.Fatalf("forwarded to %q", got)
		}
	})
}

func TestProxyJumpWithoutResolver(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	id := newIdentity(t, dir, "id_a")

	target := newTestServer(t, id.signer.PublicKey())
	bastion := newTestServer(t, id.signer.PublicKey())
	bastion.forward["srv.test:22"] = target
	net := installNetwork(t)
	net.add("10.0.0.1:2222", bastion)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{
		"[10.0.0.1]:2222": bastion.hostKey(),
		"srv.test":        target.hostKey(),
	}))
	h := srvHost(id)
	h.ProxyJump = []string{"jump@10.0.0.1:2222"}
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedWith != id.fp() {
		t.Fatalf("AuthedWith = %q", conn.AuthedWith)
	}
}

func TestParseJump(t *testing.T) {
	tests := []struct {
		in         string
		user, host string
		port       int
		wantErr    bool
	}{
		{in: "bastion", host: "bastion"},
		{in: "bob@bastion", user: "bob", host: "bastion"},
		{in: "bob@bastion:2222", user: "bob", host: "bastion", port: 2222},
		{in: "bastion:22", host: "bastion", port: 22},
		{in: "[2001:db8::1]:2222", host: "2001:db8::1", port: 2222},
		{in: "ssh://bob@bastion:2200", user: "bob", host: "bastion", port: 2200},
		{in: "bastion:notaport", wantErr: true},
		{in: "bastion:70000", wantErr: true},
		{in: "bob@", wantErr: true},
	}
	for _, tc := range tests {
		user, host, port, err := parseJump(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseJump(%q): expected an error", tc.in)
			}
			continue
		}
		if err != nil || user != tc.user || host != tc.host || port != tc.port {
			t.Errorf("parseJump(%q) = %q, %q, %d, %v; want %q, %q, %d",
				tc.in, user, host, port, err, tc.user, tc.host, tc.port)
		}
	}
}

func TestOnlyModeRejectsServerWithoutAuthentication(t *testing.T) {
	isolateAgent(t)
	k := newEd25519Signer(t)
	srv := newTestServer(t) // accepts no key at all...
	srv.noClientAuth = true // ...because it lets everyone in
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	conn, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: k})
	if err == nil {
		conn.Close()
		t.Fatal("Only mode reported success although the key never authenticated")
	}
	if !strings.Contains(err.Error(), fp(k)) {
		t.Errorf("error should name the key that was required: %v", err)
	}
	select {
	case <-srv.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the unauthenticated connection was left open")
	}
}

func TestGlobalKnownHostsStillConsultedWithUserKnownHostsFile(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	srv := newTestServer(t, user.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
	d.HostKeys.GlobalFiles = []string{knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": newEd25519Signer(t).PublicKey()})}
	d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		t.Error("prompted although the global known_hosts lists a different key")
		return true, nil
	}
	h := srvHost()
	h.UserKnownHostsFiles = []string{knownHostsFile(t, nil)} // empty per-host file
	_, err := d.Dial(context.Background(), h, AuthMode{Only: user})
	if !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
}

func TestConcurrentUnknownHostsWaitForEachOthersPrompt(t *testing.T) {
	isolateAgent(t)
	user := newEd25519Signer(t)
	net := installNetwork(t)
	hosts := []string{"one.test", "two.test"}
	for _, h := range hosts {
		net.add(h+":22", newTestServer(t, user.PublicKey()))
	}

	kh := filepath.Join(t.TempDir(), "known_hosts")
	d := newDialer(kh)
	d.Timeout = 200 * time.Millisecond
	var mu sync.Mutex
	var prompted []string
	d.HostKeys.Prompt = func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		mu.Lock()
		prompted = append(prompted, host)
		mu.Unlock()
		time.Sleep(600 * time.Millisecond) // well beyond Timeout
		return true, nil
	}

	errs := make([]error, len(hosts))
	var wg sync.WaitGroup
	for i, name := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := sshconfig.HostConfig{Alias: name, HostName: name, Port: 22, User: "alice"}
			conn, err := d.Dial(context.Background(), h, AuthMode{Only: user})
			if err == nil {
				conn.Close()
			}
			errs[i] = err
		}()
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("dial %s: %v", hosts[i], err)
		}
	}
	slices.Sort(prompted)
	if !slices.Equal(prompted, hosts) {
		t.Fatalf("prompted for %q, want each host once", prompted)
	}
	data, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "\n"); n != 2 {
		t.Fatalf("known_hosts has %d entries, want 2:\n%s", n, data)
	}
}
