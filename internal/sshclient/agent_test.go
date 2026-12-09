//go:build !windows

package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// startAgent serves an in-memory ssh-agent holding keys on a Unix socket and
// returns the socket path.
func startAgent(t *testing.T, keys ...any) (string, agent.Agent) {
	t.Helper()
	kr := agent.NewKeyring()
	for _, k := range keys {
		if err := kr.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	// Unix socket paths are limited to about 104 bytes, which t.TempDir can
	// exceed on macOS.
	dir, err := os.MkdirTemp("", "rossh-agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				agent.ServeAgent(kr, c)
			}()
		}
	}()
	return sock, kr
}

func newEd25519Key(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, s
}

func TestAgentKeysTriedFirst(t *testing.T) {
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	agentPriv, agentSigner := newEd25519Key(t)
	staged := newEd25519Signer(t)
	sock, _ := startAgent(t, agentPriv)
	t.Setenv("SSH_AUTH_SOCK", sock)

	srv := newTestServer(t, staged.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	d.Extra = []ssh.Signer{staged}
	conn, err := d.Dial(context.Background(), srvHost(a), AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	want := []string{fp(agentSigner), a.fp(), fp(staged)}
	if got := srv.offeredKeys(); !slices.Equal(got, want) {
		t.Fatalf("offered %q, want agent, identity files, Extra: %q", got, want)
	}
	if conn.AuthedWith != fp(staged) {
		t.Fatalf("AuthedWith = %q, want %q", conn.AuthedWith, fp(staged))
	}
}

func TestAgentKeyAuthenticates(t *testing.T) {
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	agentPriv, agentSigner := newEd25519Key(t)
	rsaPriv := newRSASignerKey(t)
	sock, _ := startAgent(t, agentPriv, rsaPriv.key)
	isolateAgent(t)

	srv := newTestServer(t, rsaPriv.signer.PublicKey())
	srv.sigAlgs = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512}
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	h := srvHost(a)
	h.IdentityAgent = sock // configured agent, SSH_AUTH_SOCK unset
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedWith != fp(rsaPriv.signer) {
		t.Fatalf("AuthedWith = %q, want the agent's RSA key %q", conn.AuthedWith, fp(rsaPriv.signer))
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{fp(agentSigner), fp(rsaPriv.signer)}) {
		t.Fatalf("offered %q", got)
	}
}

func TestIdentitiesOnlyFiltersAgentKeys(t *testing.T) {
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	b := newIdentity(t, dir, "id_b")
	otherPriv, other := newEd25519Key(t)
	aPriv := loadRawKey(t, a.path)
	sock, _ := startAgent(t, otherPriv, aPriv)
	t.Setenv("SSH_AUTH_SOCK", sock)

	srv := newTestServer(t, b.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	// Make id_a unreadable as a file so only the agent copy can be used.
	if err := os.Remove(a.path); err != nil {
		t.Fatal(err)
	}

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	h := srvHost(a, b)
	h.IdentitiesOnly = true
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := srv.offeredKeys()
	if slices.Contains(got, fp(other)) {
		t.Fatalf("IdentitiesOnly offered an agent key not listed as an IdentityFile: %q", got)
	}
	if !slices.Equal(got, []string{a.fp(), b.fp()}) {
		t.Fatalf("offered %q, want the agent copy of id_a, then id_b", got)
	}
	if conn.AuthedWith != b.fp() {
		t.Fatalf("AuthedWith = %q", conn.AuthedWith)
	}
}

func TestOnlyModeIgnoresAgent(t *testing.T) {
	bPriv, b := newEd25519Key(t)
	sock, _ := startAgent(t, bPriv)
	t.Setenv("SSH_AUTH_SOCK", sock)
	a := newEd25519Signer(t)

	srv := newTestServer(t, b.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	if conn, err := d.Dial(context.Background(), srvHost(), AuthMode{Only: a}); err == nil {
		conn.Close()
		t.Fatal("Only(A) authenticated with the agent's key")
	}
	if got := srv.offeredKeys(); !slices.Equal(got, []string{fp(a)}) {
		t.Fatalf("offered %q, want only %q", got, fp(a))
	}
}

func TestIdentityAgentNoneDisablesAgent(t *testing.T) {
	agentPriv, agentSigner := newEd25519Key(t)
	sock, _ := startAgent(t, agentPriv)
	t.Setenv("SSH_AUTH_SOCK", sock)
	a := newIdentity(t, t.TempDir(), "id_a")

	srv := newTestServer(t, a.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	h := srvHost(a)
	h.IdentityAgent = "none"
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := srv.offeredKeys(); slices.Contains(got, fp(agentSigner)) {
		t.Fatalf("agent used despite IdentityAgent none: %q", got)
	}
}

func TestUnavailableAgentIsIgnored(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "gone.sock"))
	a := newIdentity(t, t.TempDir(), "id_a")
	srv := newTestServer(t, a.signer.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	conn, err := d.Dial(context.Background(), srvHost(a), AuthMode{})
	if err != nil {
		t.Fatalf("a missing agent must not fail the dial: %v", err)
	}
	conn.Close()
}

func TestAgentExported(t *testing.T) {
	priv, s := newEd25519Key(t)
	sock, _ := startAgent(t, priv)
	t.Setenv("SSH_AUTH_SOCK", sock)

	ag, closer, err := Agent("")
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()
	list, err := ag.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || ssh.FingerprintSHA256(list[0]) != fp(s) {
		t.Fatalf("agent lists %v", list)
	}

	t.Setenv("SSH_AUTH_SOCK", "")
	if _, _, err := Agent(""); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("no agent: got %v, want ErrNoAgent", err)
	}
	if _, _, err := Agent(filepath.Join(t.TempDir(), "gone.sock")); !errors.Is(err, ErrNoAgent) {
		t.Fatalf("dead socket: got %v, want ErrNoAgent", err)
	}
}

func TestAgentAddress(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_AUTH_SOCK", "/run/env.sock")
	t.Setenv("ROSSH_TEST_SOCK", "/run/custom.sock")
	tests := map[string]string{
		"":                   "/run/env.sock",
		"SSH_AUTH_SOCK":      "/run/env.sock",
		"$SSH_AUTH_SOCK":     "/run/env.sock",
		"${ROSSH_TEST_SOCK}": "/run/custom.sock",
		"none":               "",
		"NONE":               "",
		"~/agent.sock":       filepath.Join(home, "agent.sock"),
		"/tmp/explicit.sock": "/tmp/explicit.sock",
	}
	for in, want := range tests {
		if got := agentAddress(in, ""); got != want {
			t.Errorf("agentAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

type rsaKey struct {
	key    any
	signer ssh.Signer
}

func newRSASignerKey(t *testing.T) rsaKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return rsaKey{key: priv, signer: signer}
}

func loadRawKey(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
