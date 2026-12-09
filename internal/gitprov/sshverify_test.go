package gitprov

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/sshclient"
)

// gitServer is a localhost SSH server that behaves like a Git host: it
// accepts only the registered key for user "git" and gives no shell (it
// rejects every channel).
type gitServer struct {
	addr    string
	hostKey ssh.Signer
}

func startGitServer(t *testing.T, accepted ssh.PublicKey) *gitServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "git" && bytes.Equal(key.Marshal(), accepted.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(hk)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					ch.Reject(ssh.Prohibited, "no shell access")
				}
			}()
		}
	}()
	return &gitServer{addr: ln.Addr().String(), hostKey: hk}
}

func (s *gitServer) endpoint(t *testing.T) Endpoint {
	host, port, _ := net.SplitHostPort(s.addr)
	n, _ := strconv.Atoi(port)
	return Endpoint{Host: host, Port: n, User: "git"}
}

func knownHostsFile(t *testing.T, addr string, key ssh.PublicKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if key != nil {
		line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, key) + "\n"
		if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func verifierFor(khFile string) *SSHVerifier {
	return &SSHVerifier{Dialer: &sshclient.Dialer{
		HostKeys: &hostkeys.Verifier{Files: []string{khFile}},
		Timeout:  5 * time.Second,
	}}
}

func TestSSHVerifierAcceptedAndRejectedKeys(t *testing.T) {
	good, bad := newTestKey(t, "good"), newTestKey(t, "bad")
	srv := startGitServer(t, good.signer.PublicKey())
	v := verifierFor(knownHostsFile(t, srv.addr, srv.hostKey.PublicKey()))
	ctx := context.Background()

	if err := v.VerifyKey(ctx, srv.endpoint(t), good.signer); err != nil {
		t.Fatalf("registered key: %v", err)
	}
	err := v.VerifyKey(ctx, srv.endpoint(t), bad.signer)
	if err == nil {
		t.Fatal("an unregistered key was reported as accepted")
	}
	if IsPermanent(err) {
		t.Fatalf("a rejected key must be retryable (the provider may be slow): %v", err)
	}
}

func TestSSHVerifierHostKeyProblemsArePermanent(t *testing.T) {
	good := newTestKey(t, "good")
	srv := startGitServer(t, good.signer.PublicKey())
	ctx := context.Background()

	// Unknown host and no way to ask: rejected, never trusted silently.
	v := verifierFor(knownHostsFile(t, srv.addr, nil))
	err := v.VerifyKey(ctx, srv.endpoint(t), good.signer)
	if !IsPermanent(err) || !errors.Is(err, hostkeys.ErrHostKeyRejected) {
		t.Fatalf("unknown host: %v", err)
	}

	// A different host key on record: a hard stop.
	other := newTestKey(t, "other")
	v = verifierFor(knownHostsFile(t, srv.addr, other.signer.PublicKey()))
	err = v.VerifyKey(ctx, srv.endpoint(t), good.signer)
	if !IsPermanent(err) || !errors.Is(err, hostkeys.ErrHostKeyMismatch) {
		t.Fatalf("changed host key: %v", err)
	}
}
