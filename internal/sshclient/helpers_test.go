package sshclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// isolateAgent keeps the developer's real ssh-agent out of a test.
func isolateAgent(t *testing.T) {
	t.Helper()
	t.Setenv("SSH_AUTH_SOCK", "")
}

// identity is a private key written to disk, as an IdentityFile.
type identity struct {
	path   string
	signer ssh.Signer
}

func (i identity) fp() string { return ssh.FingerprintSHA256(i.signer.PublicKey()) }

// newIdentity writes an unencrypted Ed25519 key (and its .pub) under dir.
func newIdentity(t *testing.T, dir, name string) identity {
	t.Helper()
	return writeIdentity(t, dir, name, keys.KeyEd25519, nil)
}

func writeIdentity(t *testing.T, dir, name string, kt keys.KeyType, passphrase []byte) identity {
	t.Helper()
	priv, line, _, err := keys.Generate(kt, 0, name, passphrase)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".pub", line, 0o644); err != nil {
		t.Fatal(err)
	}
	var s ssh.Signer
	if passphrase == nil {
		s, err = ssh.ParsePrivateKey(priv)
	} else {
		s, err = ssh.ParsePrivateKeyWithPassphrase(priv, passphrase)
	}
	if err != nil {
		t.Fatal(err)
	}
	return identity{path: path, signer: s}
}

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newRSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fp(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

// tcpPair returns two ends of a loopback TCP connection. Unlike net.Pipe it
// is buffered, so both SSH peers can send their version line at once.
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		client.Close()
		server.Close()
	})
	return client, server
}

// testServer is an in-process SSH server that accepts a fixed set of user
// keys and records which keys clients offered.
type testServer struct {
	t           *testing.T
	hostSigners []ssh.Signer
	accept      map[string]bool
	// forward maps "host:port" to a server reachable through direct-tcpip
	// channels, making this server a jump host.
	forward map[string]*testServer
	// noClientAuth lets clients in without any authentication.
	noClientAuth bool
	// ended receives a value each time a server connection ends.
	ended chan struct{}
	// sigAlgs, if set, restricts the public key signature algorithms the
	// server accepts.
	sigAlgs []string

	mu        sync.Mutex
	offered   []string // fingerprints in the order first offered
	authed    []string // fingerprints that completed authentication
	forwarded []string // direct-tcpip destinations requested
}

func newTestServer(t *testing.T, accept ...ssh.PublicKey) *testServer {
	s := &testServer{
		t:           t,
		hostSigners: []ssh.Signer{newEd25519Signer(t)},
		accept:      map[string]bool{},
		forward:     map[string]*testServer{},
		ended:       make(chan struct{}, 64),
	}
	for _, k := range accept {
		s.accept[ssh.FingerprintSHA256(k)] = true
	}
	return s
}

func (s *testServer) hostKey() ssh.PublicKey { return s.hostSigners[0].PublicKey() }

func (s *testServer) offeredKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.offered...)
}

func (s *testServer) authedKeys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.authed...)
}

func (s *testServer) forwardedTo() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.forwarded...)
}

// serve runs one SSH server connection on conn until the client goes away.
func (s *testServer) serve(conn net.Conn) {
	defer func() { s.ended <- struct{}{} }()
	defer conn.Close()
	cfg := &ssh.ServerConfig{
		NoClientAuth:            s.noClientAuth,
		PublicKeyAuthAlgorithms: s.sigAlgs,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			f := ssh.FingerprintSHA256(key)
			s.mu.Lock()
			if !containsString(s.offered, f) {
				s.offered = append(s.offered, f)
			}
			s.mu.Unlock()
			if s.accept[f] {
				return &ssh.Permissions{Extensions: map[string]string{"fp": f}}, nil
			}
			return nil, errors.New("key not accepted")
		},
	}
	for _, hk := range s.hostSigners {
		cfg.AddHostKey(hk)
	}
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	s.mu.Lock()
	if sc.Permissions != nil {
		s.authed = append(s.authed, sc.Permissions.Extensions["fp"])
	}
	s.mu.Unlock()

	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			nc.Reject(ssh.UnknownChannelType, "not supported")
			continue
		}
		var req struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if err := ssh.Unmarshal(nc.ExtraData(), &req); err != nil {
			nc.Reject(ssh.ConnectionFailed, "bad request")
			continue
		}
		dest := net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))
		s.mu.Lock()
		s.forwarded = append(s.forwarded, dest)
		s.mu.Unlock()
		next, ok := s.forward[dest]
		if !ok {
			nc.Reject(ssh.ConnectionFailed, "unknown destination")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(chReqs)
		a, b := tcpPair(s.t)
		go next.serve(b)
		go func() {
			defer ch.Close()
			defer a.Close()
			done := make(chan struct{}, 2)
			go func() { io.Copy(ch, a); done <- struct{}{} }()
			go func() { io.Copy(a, ch); done <- struct{}{} }()
			<-done
		}()
	}
}

// knownHostsFile writes a known_hosts file listing each host with its key.
func knownHostsFile(t *testing.T, entries map[string]ssh.PublicKey) string {
	t.Helper()
	var b strings.Builder
	for host, key := range entries {
		b.WriteString(knownhosts.Line([]string{host}, key) + "\n")
	}
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// network routes dialFunc calls to in-process servers by address.
type network struct {
	mu    sync.Mutex
	hosts map[string]*testServer
	// silent addresses accept the TCP connection but never speak SSH.
	silent map[string]bool
	dials  []string
}

// installNetwork replaces dialFunc for the duration of the test.
func installNetwork(t *testing.T) *network {
	t.Helper()
	n := &network{hosts: map[string]*testServer{}, silent: map[string]bool{}}
	old := dialFunc
	dialFunc = func(ctx context.Context, netw, addr string) (net.Conn, error) {
		n.mu.Lock()
		n.dials = append(n.dials, addr)
		srv, ok := n.hosts[addr]
		silent := n.silent[addr]
		n.mu.Unlock()
		if !ok && !silent {
			return nil, &net.OpError{Op: "dial", Net: netw, Err: errors.New("connection refused")}
		}
		c, s := tcpPair(t)
		if srv != nil {
			go srv.serve(s)
		}
		return c, nil
	}
	t.Cleanup(func() { dialFunc = old })
	return n
}

func (n *network) add(addr string, s *testServer) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hosts[addr] = s
}

func (n *network) addSilent(addr string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.silent[addr] = true
}

func (n *network) dialed() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dials...)
}

// mapResolver resolves aliases from a map; unknown aliases resolve to
// themselves on port 22.
type mapResolver map[string]sshconfig.HostConfig

func (m mapResolver) Resolve(alias string) sshconfig.HostConfig {
	if hc, ok := m[alias]; ok {
		return hc
	}
	return sshconfig.HostConfig{Alias: alias, HostName: alias, Port: 22}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
