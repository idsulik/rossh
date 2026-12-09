// Package sshclient opens SSH connections the way rossh needs them: host keys
// are always verified against known_hosts, ProxyJump chains are followed with
// each hop verified, and the caller learns exactly which key authenticated.
package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// DefaultTimeout is used when Dialer.Timeout is zero.
const DefaultTimeout = 20 * time.Second

// maxJumpDepth bounds nested ProxyJump resolution, which guards against
// configurations where jump hosts refer to each other.
const maxJumpDepth = 8

// preferredHostKeyAlgorithms is the order used for hosts not yet in
// known_hosts. It follows OpenSSH's preference (Ed25519 first), so the key
// the user is asked to trust is the one their own ssh would record. Host
// certificates are left out: without a matching @cert-authority line they
// could not be verified, and the plain key is shown to the user instead.
var preferredHostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSASHA256,
}

// ErrProxyCommandUnsupported is returned for hosts that use ProxyCommand,
// which would require running an external program.
var ErrProxyCommandUnsupported = errors.New("ProxyCommand is not supported")

// dialFunc opens the TCP connection to the first host of a chain. Tests
// replace it to route connections to in-process servers.
var dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// AuthMode selects the credentials offered to the final host.
type AuthMode struct {
	// Only, if set, is the single key offered: no agent, no identity files
	// and no Extra signers. Jump hosts still use the full chain.
	Only ssh.Signer
	// Exclude lists SHA256 fingerprints of keys that must not be offered
	// to the final host (jump hosts still use the full chain). It proves
	// that a login works without those keys. It is ignored with Only.
	Exclude []string
}

// Resolver looks up the effective configuration of a host alias, such as a
// ProxyJump hop.
type Resolver interface {
	Resolve(alias string) sshconfig.HostConfig
}

// Dialer opens verified SSH connections.
type Dialer struct {
	// Keyring loads identity files, asking for passphrases as needed. If nil,
	// a keyring without a passphrase prompt is used.
	Keyring *keys.Keyring
	// HostKeys verifies every host key, including those of jump hosts. It is
	// required. A host's UserKnownHostsFiles, when set, replace HostKeys.Files
	// for that host, as in OpenSSH; HostKeys.GlobalFiles are always consulted.
	HostKeys *hostkeys.Verifier
	// Resolver resolves ProxyJump hops. If nil, hops are taken literally as
	// [user@]host[:port] and use the target's identities.
	Resolver Resolver
	// Timeout bounds each network step (TCP connect, SSH handshake and
	// authentication) per host. Time spent waiting for the user to confirm
	// an unknown host key does not count. Zero means DefaultTimeout.
	Timeout time.Duration
	// Extra signers, such as staged or archived keys during a job, are tried
	// after the agent and the identity files.
	Extra []ssh.Signer
}

// Conn is an authenticated SSH connection.
type Conn struct {
	Client *ssh.Client
	// AuthedWith is the SHA256 fingerprint of the key that authenticated to
	// the final host. It is empty only if the server required no key.
	AuthedWith string
	// AuthedSigner is the signer of that key (an identity file, an agent
	// key, an Extra signer or the Only signer), or nil if AuthedWith is
	// empty. An agent signer works only while this connection is open,
	// since the agent connection closes with it.
	AuthedSigner ssh.Signer

	closers   []io.Closer // jump host clients and agent connections, in creation order
	closeOnce sync.Once
	closeErr  error
}

// Close closes the connection, then every jump host connection and agent
// connection it depends on.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		var errs []error
		if c.Client != nil {
			errs = append(errs, ignoreClosed(c.Client.Close()))
		}
		errs = append(errs, closeAll(c.closers))
		c.closeErr = errors.Join(errs...)
	})
	return c.closeErr
}

// Dial connects and authenticates to h. With a zero mode the full credential
// chain is offered: agent keys (only those matching an IdentityFile when
// IdentitiesOnly is set), then the identity files that exist, then Extra.
func (d *Dialer) Dial(ctx context.Context, h sshconfig.HostConfig, mode AuthMode) (*Conn, error) {
	if d.HostKeys == nil {
		return nil, errors.New("sshclient: Dialer.HostKeys is required; host keys are always verified")
	}
	kr := d.Keyring
	if kr == nil {
		kr = keys.NewKeyring(nil)
	}
	s := &dialSession{d: d, ctx: ctx, keyring: kr, agents: map[string][]ssh.Signer{}}

	client, authed, err := s.connect(h, mode, 0)
	if err != nil {
		closeAll(s.closers)
		return nil, err
	}
	if mode.Only != nil {
		if want := ssh.FingerprintSHA256(mode.Only.PublicKey()); authed != want {
			client.Close()
			closeAll(s.closers)
			return nil, fmt.Errorf("%s: login was not authenticated by the requested key %s", displayName(h), want)
		}
	} else if slices.Contains(mode.Exclude, authed) && authed != "" {
		client.Close()
		closeAll(s.closers)
		return nil, fmt.Errorf("%s: login was authenticated by the excluded key %s", displayName(h), authed)
	}
	signer := s.authedSigner
	if signer == nil || ssh.FingerprintSHA256(signer.PublicKey()) != authed {
		signer = nil
	}
	return &Conn{Client: client, AuthedWith: authed, AuthedSigner: signer, closers: s.closers}, nil
}

// dialSession holds the state of one Dial call.
type dialSession struct {
	d       *Dialer
	ctx     context.Context
	keyring *keys.Keyring
	agents  map[string][]ssh.Signer // agent signers by IdentityAgent value
	closers []io.Closer
	// authedSigner is the signer that authenticated the latest successful
	// handshake. Jump hosts are always reached before the host behind
	// them, so after connect returns it belongs to the final host.
	authedSigner ssh.Signer
}

func (s *dialSession) timeout() time.Duration {
	if s.d.Timeout > 0 {
		return s.d.Timeout
	}
	return DefaultTimeout
}

// connect returns an authenticated client for h, following h's ProxyJump.
// It returns the fingerprint of the key that authenticated to h.
func (s *dialSession) connect(h sshconfig.HostConfig, mode AuthMode, depth int) (*ssh.Client, string, error) {
	if h.ProxyCommand != "" {
		return nil, "", fmt.Errorf("%s: %w", displayName(h), ErrProxyCommandUnsupported)
	}
	if err := s.ctx.Err(); err != nil {
		return nil, "", err
	}

	if len(h.ProxyJump) == 0 {
		auth, err := s.auth(h, mode)
		if err != nil {
			return nil, "", err
		}
		addr := hostPort(h)
		dctx, cancel := context.WithTimeout(s.ctx, s.timeout())
		raw, err := dialFunc(dctx, "tcp", addr)
		cancel()
		if err != nil {
			return nil, "", fmt.Errorf("connect to %s: %w", addr, err)
		}
		return s.handshake(raw, addr, h, auth)
	}

	if depth >= maxJumpDepth {
		return nil, "", fmt.Errorf("%s: ProxyJump chain is longer than %d hops", displayName(h), maxJumpDepth)
	}
	hops := make([]sshconfig.HostConfig, len(h.ProxyJump))
	for i, spec := range h.ProxyJump {
		hop, err := s.resolveHop(spec, h)
		if err != nil {
			return nil, "", err
		}
		hops[i] = hop
	}

	// The first hop is reached with its own configuration, including its own
	// ProxyJump. Later hops and the target are reached through the previous
	// hop, as with OpenSSH's ProxyJump. Each hop uses the full chain.
	via, _, err := s.connect(hops[0], AuthMode{}, depth+1)
	if err != nil {
		return nil, "", fmt.Errorf("jump host %s: %w", h.ProxyJump[0], err)
	}
	s.closers = append(s.closers, via)
	for i, hop := range hops[1:] {
		next, _, err := s.through(via, hop, AuthMode{})
		if err != nil {
			return nil, "", fmt.Errorf("jump host %s: %w", h.ProxyJump[i+1], err)
		}
		s.closers = append(s.closers, next)
		via = next
	}
	return s.through(via, h, mode)
}

// through connects to h over a direct-tcpip channel of via.
func (s *dialSession) through(via *ssh.Client, h sshconfig.HostConfig, mode AuthMode) (*ssh.Client, string, error) {
	auth, err := s.auth(h, mode)
	if err != nil {
		return nil, "", err
	}
	addr := hostPort(h)
	dctx, cancel := context.WithTimeout(s.ctx, s.timeout())
	raw, err := via.DialContext(dctx, "tcp", addr)
	cancel()
	if err != nil {
		return nil, "", fmt.Errorf("connect to %s through jump host: %w", addr, err)
	}
	return s.handshake(raw, addr, h, auth)
}

// handshake runs the SSH handshake and authentication on raw. raw is closed
// on failure.
func (s *dialSession) handshake(raw net.Conn, addr string, h sshconfig.HostConfig, auth *authSet) (*ssh.Client, string, error) {
	timeout := s.timeout()
	wd := newWatchdog(s.ctx, raw, timeout)

	v := *s.d.HostKeys
	if len(h.UserKnownHostsFiles) > 0 {
		v.Files = h.UserKnownHostsFiles
	}
	// The timeout covers the network, not the user: it is paused while this
	// connection waits for another host's prompt and for its own. If it has
	// already expired, the user is not asked. Cancelling ctx still aborts.
	v.Hold = wd.hold
	algos := v.HostKeyAlgorithms(addr)
	known := algos != nil
	if !known {
		algos = preferredHostKeyAlgorithms
	}

	rec := &authRecorder{}
	cfg := &ssh.ClientConfig{
		User:              h.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(wrapSigners(auth.signers, rec)...)},
		HostKeyCallback:   v.Callback(s.ctx),
		HostKeyAlgorithms: algos,
	}
	c, chans, reqs, err := ssh.NewClientConn(raw, addr, cfg)
	if reason := wd.stop(); reason != nil {
		if err == nil {
			c.Close()
		}
		raw.Close()
		return nil, "", fmt.Errorf("ssh %s: %w", addr, reason)
	}
	if err != nil {
		raw.Close()
		var neg *ssh.AlgorithmNegotiationError
		if known && errors.As(err, &neg) && neg.What == "host key" {
			return nil, "", fmt.Errorf("%w: %s no longer offers the host key types recorded in known_hosts (%s); it offers %s",
				hostkeys.ErrHostKeyMismatch, knownHostsName(addr), strings.Join(algos, ", "),
				strings.Join(neg.RequestedAlgorithms, ", "))
		}
		if !errors.Is(err, hostkeys.ErrHostKeyMismatch) && !errors.Is(err, hostkeys.ErrHostKeyRejected) {
			err = errors.Join(append([]error{err}, auth.skipped...)...)
		}
		return nil, "", fmt.Errorf("ssh %s@%s: %w", h.User, addr, err)
	}
	s.authedSigner = rec.getSigner()
	return ssh.NewClient(c, chans, reqs), rec.get(), nil
}

// authSet is the credential list for one host, with the reasons any
// identity was left out.
type authSet struct {
	signers []ssh.Signer
	skipped []error
}

// auth builds the credentials for h. It runs before connecting, so that any
// passphrase prompt does not hold a half-open connection.
func (s *dialSession) auth(h sshconfig.HostConfig, mode AuthMode) (*authSet, error) {
	if mode.Only != nil {
		return &authSet{signers: []ssh.Signer{mode.Only}}, nil
	}

	set := &authSet{}
	seen := map[string]bool{}
	add := func(sg ssh.Signer) {
		if slices.Contains(mode.Exclude, ssh.FingerprintSHA256(sg.PublicKey())) {
			return
		}
		k := string(sg.PublicKey().Marshal())
		if !seen[k] {
			seen[k] = true
			set.signers = append(set.signers, sg)
		}
	}

	agentKeys, err := s.agentKeys(h.IdentityAgent)
	if err != nil {
		set.skipped = append(set.skipped, err)
	}

	idents := identities(h.IdentityFiles)
	if h.IdentitiesOnly {
		allowed := map[string]bool{}
		for i := range idents {
			id := &idents[i]
			if id.pub == nil && id.private {
				// No .pub file: load the key to learn its public half.
				sg, err := s.keyring.Signer(s.ctx, id.path)
				if err != nil {
					if s.ctx.Err() != nil {
						return nil, s.ctx.Err()
					}
					set.skipped = append(set.skipped, err)
					id.private = false
					continue
				}
				id.signer, id.pub = sg, sg.PublicKey()
			}
			if id.pub != nil {
				allowed[string(id.pub.Marshal())] = true
			}
		}
		var filtered []ssh.Signer
		for _, sg := range agentKeys {
			if allowed[string(sg.PublicKey().Marshal())] {
				filtered = append(filtered, sg)
			}
		}
		agentKeys = filtered
	}

	for _, sg := range agentKeys {
		add(sg)
	}
	for _, id := range idents {
		if !id.private {
			continue
		}
		if id.pub != nil && seen[string(id.pub.Marshal())] {
			continue // already offered by the agent; no passphrase needed
		}
		if id.pub != nil && slices.Contains(mode.Exclude, ssh.FingerprintSHA256(id.pub)) {
			continue // excluded; no passphrase needed
		}
		sg := id.signer
		if sg == nil {
			sg, err = s.keyring.Signer(s.ctx, id.path)
			if err != nil {
				if s.ctx.Err() != nil {
					return nil, s.ctx.Err()
				}
				set.skipped = append(set.skipped, err)
				continue
			}
		}
		add(sg)
	}
	for _, sg := range s.d.Extra {
		add(sg)
	}

	if len(set.signers) == 0 {
		what := "no SSH keys available (no agent keys, no usable identity files)"
		if len(mode.Exclude) > 0 {
			what = "no SSH keys available besides the excluded ones"
		}
		return nil, errors.Join(append([]error{
			fmt.Errorf("%s: %s", displayName(h), what),
		}, set.skipped...)...)
	}
	return set, nil
}

// agentKeys returns the signers of the agent selected by identityAgent,
// connecting at most once per Dial call.
func (s *dialSession) agentKeys(identityAgent string) ([]ssh.Signer, error) {
	if signers, ok := s.agents[identityAgent]; ok {
		return signers, nil
	}
	signers, closer, err := agentSigners(identityAgent)
	if closer != nil {
		s.closers = append(s.closers, closer)
	}
	s.agents[identityAgent] = signers
	return signers, err
}

// identityFile is one IdentityFile entry.
type identityFile struct {
	path    string
	private bool          // a regular file exists at path
	pub     ssh.PublicKey // from path+".pub" (or path itself if it is a public key)
	signer  ssh.Signer    // loaded early for IdentitiesOnly
}

// identities lists the IdentityFiles that exist as a private key or have a
// public key on disk. A missing path is skipped; this covers the default
// identities that sshconfig adds when none is configured.
func identities(paths []string) []identityFile {
	var out []identityFile
	for _, p := range paths {
		id := identityFile{path: p}
		if strings.HasSuffix(p, ".pub") {
			id.pub = readPublicKey(p)
		} else {
			if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
				id.private = true
			}
			id.pub = readPublicKey(p + ".pub")
		}
		if id.private || id.pub != nil {
			out = append(out, id)
		}
	}
	return out
}

func readPublicKey(path string) ssh.PublicKey {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil
	}
	return pub
}

// resolveHop turns a ProxyJump entry into a host configuration.
func (s *dialSession) resolveHop(spec string, target sshconfig.HostConfig) (sshconfig.HostConfig, error) {
	user, host, port, err := parseJump(spec)
	if err != nil {
		return sshconfig.HostConfig{}, fmt.Errorf("%s: %w", displayName(target), err)
	}
	var hc sshconfig.HostConfig
	if s.d.Resolver != nil {
		hc = s.d.Resolver.Resolve(host)
	} else {
		hc = sshconfig.HostConfig{
			Alias:               host,
			IdentityFiles:       target.IdentityFiles,
			IdentitiesOnly:      target.IdentitiesOnly,
			IdentityAgent:       target.IdentityAgent,
			UserKnownHostsFiles: target.UserKnownHostsFiles,
		}
	}
	if hc.HostName == "" {
		hc.HostName = host
	}
	if user != "" {
		hc.User = user
	}
	if hc.User == "" {
		hc.User = target.User
	}
	if port != 0 {
		hc.Port = port
	}
	return hc, nil
}

// parseJump splits a ProxyJump entry of the form [ssh://][user@]host[:port].
// port is 0 when not given.
func parseJump(spec string) (user, host string, port int, err error) {
	rest := strings.TrimPrefix(strings.TrimSpace(spec), "ssh://")
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		user, rest = rest[:i], rest[i+1:]
	}
	var portStr string
	switch {
	case strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]"):
		host = rest[1 : len(rest)-1]
	case strings.HasPrefix(rest, "["):
		host, portStr, err = net.SplitHostPort(rest)
		if err != nil {
			return "", "", 0, fmt.Errorf("invalid ProxyJump entry %q: %w", spec, err)
		}
	case strings.Count(rest, ":") == 1:
		host, portStr, _ = strings.Cut(rest, ":")
	default:
		host = rest
	}
	if host == "" {
		return "", "", 0, fmt.Errorf("invalid ProxyJump entry %q: missing host", spec)
	}
	if portStr != "" {
		port, err = strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", "", 0, fmt.Errorf("invalid ProxyJump entry %q: bad port %q", spec, portStr)
		}
	}
	return user, host, port, nil
}

func hostPort(h sshconfig.HostConfig) string {
	host := h.HostName
	if host == "" {
		host = h.Alias
	}
	port := h.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// knownHostsName formats host:port the way known_hosts and prompts show it.
func knownHostsName(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "22" {
		return host
	}
	return "[" + host + "]:" + port
}

func displayName(h sshconfig.HostConfig) string {
	if h.Alias != "" {
		return h.Alias
	}
	return hostPort(h)
}

// closeAll closes closers in reverse creation order.
func closeAll(closers []io.Closer) error {
	var errs []error
	for i := len(closers) - 1; i >= 0; i-- {
		errs = append(errs, ignoreClosed(closers[i].Close()))
	}
	return errors.Join(errs...)
}

// ignoreClosed drops the errors returned for closing something that its
// peer or a dependent close already shut down.
func ignoreClosed(err error) error {
	if err == nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// watchdog closes a connection when the handshake takes longer than the
// timeout or the context ends. The timer can be paused while the user is
// being asked about a host key.
type watchdog struct {
	mu      sync.Mutex
	conn    net.Conn
	timeout time.Duration
	timer   *time.Timer
	stopCtx func() bool
	reason  error
	stopped bool
}

func newWatchdog(ctx context.Context, conn net.Conn, timeout time.Duration) *watchdog {
	w := &watchdog{conn: conn, timeout: timeout}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.timer = time.AfterFunc(timeout, func() {
		w.fire(fmt.Errorf("no response within %s: %w", timeout, os.ErrDeadlineExceeded))
	})
	w.stopCtx = context.AfterFunc(ctx, func() { w.fire(ctx.Err()) })
	return w
}

func (w *watchdog) fire(reason error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped || w.reason != nil {
		return
	}
	w.reason = reason
	w.conn.Close()
}

// hold pauses the timer and returns the function that restarts it. It fails
// if the watchdog has already closed the connection.
func (w *watchdog) hold() (func(), error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.reason != nil {
		return nil, w.reason
	}
	w.timer.Stop()
	return w.resume, nil
}

func (w *watchdog) resume() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopped && w.reason == nil {
		w.timer.Reset(w.timeout)
	}
}

// stop disarms the watchdog and reports why it closed the connection, if it
// did.
func (w *watchdog) stop() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	w.timer.Stop()
	w.stopCtx()
	return w.reason
}

// authRecorder remembers which key last produced an authentication
// signature. x/crypto/ssh asks the server whether it accepts a key before
// signing with it, so the last key that signed is the one that logged in.
type authRecorder struct {
	mu     sync.Mutex
	fp     string
	signer ssh.Signer // the unwrapped signer of fp
}

func (r *authRecorder) signed(fp string, signer ssh.Signer) {
	r.mu.Lock()
	r.fp, r.signer = fp, signer
	r.mu.Unlock()
}

func (r *authRecorder) get() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fp
}

func (r *authRecorder) getSigner() ssh.Signer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signer
}

// wrapSigners wraps each signer so that signing is recorded. The wrappers
// keep the algorithm interfaces of the original, so RSA keys still sign with
// rsa-sha2-256/512.
func wrapSigners(signers []ssh.Signer, rec *authRecorder) []ssh.Signer {
	out := make([]ssh.Signer, len(signers))
	for i, sg := range signers {
		base := recordingSigner{Signer: sg, rec: rec, fp: ssh.FingerprintSHA256(sg.PublicKey())}
		switch t := sg.(type) {
		case ssh.MultiAlgorithmSigner:
			out[i] = recordingMultiSigner{recordingAlgSigner{base, t}, t}
		case ssh.AlgorithmSigner:
			out[i] = recordingAlgSigner{base, t}
		default:
			out[i] = base
		}
	}
	return out
}

type recordingSigner struct {
	ssh.Signer
	rec *authRecorder
	fp  string
}

func (s recordingSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	s.rec.signed(s.fp, s.Signer)
	return s.Signer.Sign(rand, data)
}

type recordingAlgSigner struct {
	recordingSigner
	as ssh.AlgorithmSigner
}

func (s recordingAlgSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	s.rec.signed(s.fp, s.Signer)
	return s.as.SignWithAlgorithm(rand, data, algorithm)
}

type recordingMultiSigner struct {
	recordingAlgSigner
	ms ssh.MultiAlgorithmSigner
}

func (s recordingMultiSigner) Algorithms() []string { return s.ms.Algorithms() }
