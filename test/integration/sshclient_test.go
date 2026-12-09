//go:build integration

package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// userKey is a client key written to a temporary IdentityFile.
type userKey struct {
	path   string
	line   string // authorized_keys line
	signer ssh.Signer
}

func newUserKey(t *testing.T, name string) userKey {
	t.Helper()
	priv, line, _, err := keys.Generate(keys.KeyEd25519, 0, name, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return userKey{path: path, line: strings.TrimSpace(string(line)), signer: s}
}

func (k userKey) fp() string { return ssh.FingerprintSHA256(k.signer.PublicKey()) }

func writeKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newDialer(knownHosts string) *sshclient.Dialer {
	return &sshclient.Dialer{
		Keyring:  keys.NewKeyring(nil),
		HostKeys: &hostkeys.Verifier{Files: []string{knownHosts}},
		Timeout:  20 * time.Second,
	}
}

func hostConfig(s *SSHD, alias string, k userKey) sshconfig.HostConfig {
	return sshconfig.HostConfig{
		Alias:         alias,
		HostName:      s.Host,
		Port:          s.Port,
		User:          SSHUser,
		IdentityFiles: []string{k.path},
		IdentityAgent: "none",
	}
}

// run executes cmd over conn and returns its trimmed standard output.
func run(t *testing.T, conn *sshclient.Conn, cmd string) string {
	t.Helper()
	sess, err := conn.Client.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer sess.Close()
	out, err := sess.Output(cmd)
	if err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return strings.TrimSpace(string(out))
}

func TestDialDirect(t *testing.T) {
	key := newUserKey(t, "id_ed25519")
	other := newUserKey(t, "id_other")
	srv := StartSSHD(t, SSHDOptions{AuthorizedKeys: key.line + "\n"})
	ctx := context.Background()

	t.Run("known host, full chain", func(t *testing.T) {
		d := newDialer(writeKnownHosts(t, srv.KnownHostsLine()))
		h := hostConfig(srv, "direct", key)
		// A missing default identity is skipped, and a key the server
		// does not accept is tried first.
		h.IdentityFiles = []string{filepath.Join(t.TempDir(), "id_rsa"), other.path, key.path}
		conn, err := d.Dial(ctx, h, sshclient.AuthMode{})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if conn.AuthedWith != key.fp() {
			t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, key.fp())
		}
		if got := run(t, conn, "whoami"); got != SSHUser {
			t.Fatalf("whoami = %q", got)
		}
	})

	t.Run("only mode", func(t *testing.T) {
		d := newDialer(writeKnownHosts(t, srv.KnownHostsLine()))
		h := hostConfig(srv, "direct", key) // lists the accepted key
		if conn, err := d.Dial(ctx, h, sshclient.AuthMode{Only: other.signer}); err == nil {
			conn.Close()
			t.Fatal("Only(other) logged in although only key is authorized")
		}
		conn, err := d.Dial(ctx, h, sshclient.AuthMode{Only: key.signer})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if conn.AuthedWith != key.fp() {
			t.Fatalf("AuthedWith = %q", conn.AuthedWith)
		}
	})

	t.Run("trust on first use", func(t *testing.T) {
		kh := filepath.Join(t.TempDir(), "known_hosts")
		d := newDialer(kh)
		var prompts int
		d.HostKeys.Prompt = func(ctx context.Context, host string, k ssh.PublicKey) (bool, error) {
			prompts++
			if host != knownhosts.Normalize(srv.Addr()) {
				t.Errorf("prompt host = %q", host)
			}
			if ssh.FingerprintSHA256(k) != ssh.FingerprintSHA256(srv.HostKey) {
				t.Errorf("prompt shows %s, want the server's Ed25519 key", ssh.FingerprintSHA256(k))
			}
			return true, nil
		}
		h := hostConfig(srv, "direct", key)
		for i := 0; i < 2; i++ {
			conn, err := d.Dial(ctx, h, sshclient.AuthMode{})
			if err != nil {
				t.Fatalf("dial %d: %v", i+1, err)
			}
			conn.Close()
		}
		if prompts != 1 {
			t.Fatalf("prompted %d times, want 1", prompts)
		}
		data, err := os.ReadFile(kh)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(data), knownhosts.Normalize(srv.Addr())+" ") {
			t.Fatalf("known_hosts = %q", data)
		}
	})

	t.Run("unknown host rejected", func(t *testing.T) {
		d := newDialer(filepath.Join(t.TempDir(), "known_hosts"))
		d.HostKeys.Prompt = func(context.Context, string, ssh.PublicKey) (bool, error) { return false, nil }
		_, err := d.Dial(ctx, hostConfig(srv, "direct", key), sshclient.AuthMode{})
		if !errors.Is(err, hostkeys.ErrHostKeyRejected) {
			t.Fatalf("got %v, want ErrHostKeyRejected", err)
		}
	})
}

func TestDialViaProxyJump(t *testing.T) {
	key := newUserKey(t, "id_ed25519")
	bastion, target := StartBastionPair(t, SSHDOptions{AuthorizedKeys: key.line + "\n"})
	ctx := context.Background()

	d := newDialer(writeKnownHosts(t, bastion.KnownHostsLine(), target.KnownHostsLine()))
	d.Resolver = resolverFunc(func(alias string) sshconfig.HostConfig {
		if alias != "bastion" {
			t.Errorf("unexpected resolve of %q", alias)
		}
		return hostConfig(bastion, "bastion", key)
	})

	h := hostConfig(target, "target", key)
	h.ProxyJump = []string{"bastion"}
	conn, err := d.Dial(ctx, h, sshclient.AuthMode{Only: key.signer})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedWith != key.fp() {
		t.Fatalf("AuthedWith = %q", conn.AuthedWith)
	}

	want := strings.TrimSpace(target.Exec(t, "hostname"))
	if got := run(t, conn, "hostname"); got != want {
		t.Fatalf("session ran on %q, want the target %q", got, want)
	}
	if bastionName := strings.TrimSpace(bastion.Exec(t, "hostname")); bastionName == want {
		t.Fatal("bastion and target share a hostname; the test cannot tell them apart")
	}

	t.Run("changed target key behind the bastion", func(t *testing.T) {
		wrong := newUserKey(t, "not_a_host_key").signer.PublicKey()
		d := newDialer(writeKnownHosts(t,
			bastion.KnownHostsLine(),
			knownhosts.Line([]string{knownhosts.Normalize(target.Addr())}, wrong),
		))
		d.Resolver = resolverFunc(func(string) sshconfig.HostConfig { return hostConfig(bastion, "bastion", key) })
		_, err := d.Dial(ctx, h, sshclient.AuthMode{})
		if !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
			t.Fatalf("got %v, want ErrHostKeyMismatch", err)
		}
	})
}

func TestDialRejectsChangedHostKey(t *testing.T) {
	key := newUserKey(t, "id_ed25519")
	srv := StartSSHD(t, SSHDOptions{AuthorizedKeys: key.line + "\n"})

	wrong := newUserKey(t, "not_a_host_key").signer.PublicKey()
	kh := writeKnownHosts(t, knownhosts.Line([]string{knownhosts.Normalize(srv.Addr())}, wrong))
	before, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	d := newDialer(kh)
	d.HostKeys.Prompt = func(context.Context, string, ssh.PublicKey) (bool, error) {
		t.Error("prompted on a changed host key")
		return true, nil
	}

	_, err = d.Dial(context.Background(), hostConfig(srv, "changed", key), sshclient.AuthMode{})
	if !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
	after, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("known_hosts changed after a mismatch")
	}
}

func TestHarnessOptions(t *testing.T) {
	key := newUserKey(t, "id_ed25519")
	content := "# managed by test\r\n" + key.line + " trailing comment"
	srv := StartSSHD(t, SSHDOptions{AuthorizedKeys: content, DisableSFTP: true, NoisyProfile: true})

	if got := string(srv.ReadAuthorizedKeys(t)); got != content {
		t.Fatalf("authorized_keys = %q, want %q", got, content)
	}
	if out := srv.Exec(t, "grep -c '^Subsystem' /etc/ssh/sshd_config || true"); strings.TrimSpace(out) != "0" {
		t.Fatalf("sftp subsystem still configured: %q", out)
	}

	d := newDialer(writeKnownHosts(t, srv.KnownHostsLine()))
	conn, err := d.Dial(context.Background(), hostConfig(srv, "noisy", key), sshclient.AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := run(t, conn, "echo ok"); got != "Welcome!\nok" {
		t.Fatalf("noisy shell output = %q", got)
	}
	if sess, err := conn.Client.NewSession(); err == nil {
		if err := sess.RequestSubsystem("sftp"); err == nil {
			t.Error("sftp subsystem available although disabled")
		}
		sess.Close()
	}

	srv.SetAuthorizedKeys(t, "")
	if got := srv.ReadAuthorizedKeys(t); len(got) != 0 {
		t.Fatalf("authorized_keys not cleared: %q", got)
	}
}

type resolverFunc func(alias string) sshconfig.HostConfig

func (f resolverFunc) Resolve(alias string) sshconfig.HostConfig { return f(alias) }
