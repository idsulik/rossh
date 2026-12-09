//go:build !windows

package sshclient

import (
	"context"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestAuthedSignerIsTheKeyThatLoggedIn checks that Conn.AuthedSigner is the
// signer behind AuthedWith and can log in again on its own (Only mode), as
// the removal job's verification does.
func TestAuthedSignerIsTheKeyThatLoggedIn(t *testing.T) {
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
	if conn.AuthedSigner == nil {
		t.Fatal("AuthedSigner is nil")
	}
	if got := ssh.FingerprintSHA256(conn.AuthedSigner.PublicKey()); got != b.fp() || got != conn.AuthedWith {
		t.Fatalf("AuthedSigner is %s, want %s (AuthedWith %s)", got, b.fp(), conn.AuthedWith)
	}
	again, err := d.Dial(context.Background(), srvHost(a, b), AuthMode{Only: conn.AuthedSigner})
	if err != nil {
		t.Fatalf("Only(AuthedSigner): %v", err)
	}
	defer again.Close()
	if again.AuthedWith != b.fp() || again.AuthedSigner == nil || ssh.FingerprintSHA256(again.AuthedSigner.PublicKey()) != b.fp() {
		t.Fatalf("Only login: AuthedWith %q, AuthedSigner %v", again.AuthedWith, again.AuthedSigner)
	}
}

// TestAuthedSignerFromAgentWorksWhileConnOpen: an agent-only key is usable
// for an Only login while the connection that found it is open.
func TestAuthedSignerFromAgentWorksWhileConnOpen(t *testing.T) {
	dir := t.TempDir()
	a := newIdentity(t, dir, "id_a")
	agentPriv, agentSigner := newEd25519Key(t)
	sock, _ := startAgent(t, agentPriv)
	isolateAgent(t)

	srv := newTestServer(t, agentSigner.PublicKey())
	net := installNetwork(t)
	net.add(srvAddr, srv)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{"srv.test": srv.hostKey()}))
	h := srvHost(a)
	h.IdentityAgent = sock
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedSigner == nil || ssh.FingerprintSHA256(conn.AuthedSigner.PublicKey()) != fp(agentSigner) {
		t.Fatalf("AuthedSigner = %v, want the agent key %s", conn.AuthedSigner, fp(agentSigner))
	}
	again, err := d.Dial(context.Background(), h, AuthMode{Only: conn.AuthedSigner})
	if err != nil {
		t.Fatalf("Only(agent signer): %v", err)
	}
	again.Close()
}

// TestAuthedSignerIsTheTargetsKeyBehindJumpHost: the jump host's key is
// never reported as the target's.
func TestAuthedSignerIsTheTargetsKeyBehindJumpHost(t *testing.T) {
	isolateAgent(t)
	dir := t.TempDir()
	jumpID := newIdentity(t, dir, "id_jump")
	userID := newIdentity(t, dir, "id_user")

	target := newTestServer(t, userID.signer.PublicKey())
	bastion := newTestServer(t, jumpID.signer.PublicKey())
	bastion.forward["srv.test:22"] = target
	net := installNetwork(t)
	net.add("bastion.test:2200", bastion)

	d := newDialer(knownHostsFile(t, map[string]ssh.PublicKey{
		"[bastion.test]:2200": bastion.hostKey(),
		"srv.test":            target.hostKey(),
	}))
	d.Resolver = mapResolver{"bastion": {
		Alias: "bastion", HostName: "bastion.test", Port: 2200, User: "jump",
		IdentityFiles: []string{jumpID.path},
	}}
	h := srvHost(userID)
	h.ProxyJump = []string{"bastion"}
	conn, err := d.Dial(context.Background(), h, AuthMode{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.AuthedSigner == nil || ssh.FingerprintSHA256(conn.AuthedSigner.PublicKey()) != userID.fp() {
		t.Fatalf("AuthedSigner = %v, want the target's key %s", conn.AuthedSigner, userID.fp())
	}
}
