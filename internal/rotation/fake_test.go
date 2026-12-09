package rotation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

// errFakeOffline is returned by an unreachable fake server.
var errFakeOffline = errors.New("fake: connection lost")

// fakeServer is an in-memory server: one authorized_keys file plus fault
// injection hooks. All fields are guarded by the owning fakeNet's mutex.
type fakeServer struct {
	id      string
	data    []byte
	mode    fs.FileMode
	symlink bool

	// FailWriteN makes the Nth WriteAuthorizedKeys call (1-based) fail
	// without changing the file.
	FailWriteN int
	// FailVerify rejects every Only-mode connection.
	FailVerify bool
	// FailVerifyN rejects the Nth Only-mode connection (1-based).
	// A key rejected by FailVerify or FailVerifyN counts as not accepted
	// (for the invariant and for default-mode logins) until an Only-mode
	// login with it succeeds again.
	FailVerifyN int
	// LateWriteN makes the Nth WriteAuthorizedKeys call (1-based) hang
	// until its context is done and return a *remote.PendingWriteError.
	// The write is still in flight, as an SFTP rename already sent to a
	// slow server: it lands LateDelay after the call started (or when the
	// call gives up, if that is later), whether or not the session is
	// still open, and then settles the PendingWriteError as replaced.
	LateWriteN int
	LateDelay  time.Duration
	// LateUnknown makes the client never learn the late write's outcome
	// (the connection is lost before the server answers): the
	// PendingWriteError settles as unknown when the write lands.
	LateUnknown bool
	// LateFails makes the late write never land: the PendingWriteError
	// settles as known not replaced after LateDelay.
	LateFails bool
	// Reject lists fingerprints the server refuses in every mode, even
	// when they are in the file (e.g. a key type sshd does not allow).
	Reject map[string]bool
	// OnFailedWrite, if set, is called (without the lock held) after a
	// write failed because of FailWriteN, with the write call number.
	OnFailedWrite func(n int)
	// DropAfterAdd takes the server offline right after the first
	// successful write: open sessions die and new connections fail.
	DropAfterAdd bool
	// DropAfterWriteN does the same after the Nth successful write.
	DropAfterWriteN int
	// HangReads makes ReadAuthorizedKeys block until its context is done
	// or its session is closed.
	HangReads bool
	// BackupErr, if set, is returned by Backup.
	BackupErr error
	// OnWrite, if set, is called (without the lock held) after each
	// successful write with the write number.
	OnWrite func(n int)
	// OnVerified, if set, is called (without the lock held) after each
	// successful Only-mode connection with its number.
	OnVerified func(n int)
	// AlsoAccept lists fingerprints the server accepts even though they
	// are not in authorized_keys (an AuthorizedKeysCommand, another
	// AuthorizedKeysFile or a certificate).
	AlsoAccept map[string]bool
	// NoAuthedSigner makes default-mode sessions report no signer for the
	// key they logged in with.
	NoAuthedSigner bool
	// version is the SSH version string the server sends
	// (fakeDefaultVersion if empty).
	version string
	// OnRead, if set, is called (without the lock held) after each
	// successful read of a regular file, with the read number, before the
	// data is returned.
	OnRead func(n int)

	offline         bool
	missing         bool            // authorized_keys does not exist
	faultRejected   map[string]bool // keys refused by FailVerify/FailVerifyN
	writeCalls      int             // attempted writes
	writes          []fakeWrite
	backups         map[string][]byte
	reads           int
	onlyConnects    int
	defaultConnects int
	defaultAuthed   []string // AuthedWith of each default-mode connection
	sessions        []*fakeSession
	violations      []string
}

type fakeWrite struct {
	session int
	data    []byte
}

// fakeNet is a set of fake servers keyed by host ID. It implements Connector.
type fakeNet struct {
	mu      sync.Mutex
	servers map[string]*fakeServer
	// held are the keys offered in default mode before any extra signers,
	// standing in for the agent and identity files.
	held []ssh.PublicKey
	// invariant are the keys the user holds locally; every write must
	// leave at least one of them in the file.
	invariant []ssh.PublicKey
	// noInvariant turns off the per-write invariant check, for tests in
	// which the file is broken on purpose.
	noInvariant bool
	// onConnect, if set, runs (without the lock held) before each
	// connection attempt; an error fails the attempt.
	onConnect func(hostID string, mode sshclient.AuthMode) error
	// signers are the private halves of held keys by fingerprint, handed
	// out by AuthedSigner of default-mode sessions.
	signers map[string]ssh.Signer

	// late tracks late writes that have not landed yet.
	late sync.WaitGroup

	nextSession int
	openEdit    int
	maxOpenEdit int
	extraSeen   [][]ssh.PublicKey
}

func newFakeNet(held ...ssh.PublicKey) *fakeNet {
	return &fakeNet{
		servers:   map[string]*fakeServer{},
		held:      held,
		invariant: append([]ssh.PublicKey(nil), held...),
	}
}

// add registers a server for hostID with the given authorized_keys content.
func (n *fakeNet) add(hostID string, data string) *fakeServer {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := &fakeServer{id: hostID, data: []byte(data), mode: 0o600, backups: map[string][]byte{}, faultRejected: map[string]bool{}}
	n.servers[hostID] = s
	return s
}

// hold adds pub to the keys the user holds locally (for the invariant).
func (n *fakeNet) hold(pub ssh.PublicKey) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, k := range n.invariant {
		if bytes.Equal(k.Marshal(), pub.Marshal()) {
			return
		}
	}
	n.invariant = append(n.invariant, pub)
}

// with runs f with the lock held, for reading or changing server state.
func (n *fakeNet) with(f func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f()
}

func (n *fakeNet) Connect(ctx context.Context, hostID string, mode sshclient.AuthMode) (Session, error) {
	return n.connect(ctx, hostID, mode, nil)
}

// withExtra implements extraSignerConnector: default-mode connections also
// offer the given signers, as the SSHConnector's Dialer.Extra does.
func (n *fakeNet) withExtra(signers []ssh.Signer) Connector {
	pubs := make([]ssh.PublicKey, len(signers))
	for i, s := range signers {
		pubs[i] = s.PublicKey()
	}
	n.mu.Lock()
	n.extraSeen = append(n.extraSeen, pubs)
	n.mu.Unlock()
	return &fakeExtraConnector{net: n, extra: pubs}
}

type fakeExtraConnector struct {
	net   *fakeNet
	extra []ssh.PublicKey
}

func (c *fakeExtraConnector) Connect(ctx context.Context, hostID string, mode sshclient.AuthMode) (Session, error) {
	return c.net.connect(ctx, hostID, mode, c.extra)
}

func (n *fakeNet) connect(ctx context.Context, hostID string, mode sshclient.AuthMode, extra []ssh.PublicKey) (Session, error) {
	if n.onConnect != nil {
		if err := n.onConnect(hostID, mode); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sess, hook, err := n.connectLocked(hostID, mode, extra)
	if hook != nil {
		hook()
	}
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func (n *fakeNet) connectLocked(hostID string, mode sshclient.AuthMode, extra []ssh.PublicKey) (*fakeSession, func(), error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s, ok := n.servers[hostID]
	if !ok {
		return nil, nil, fmt.Errorf("fake: unknown host %q", hostID)
	}
	if s.offline {
		return nil, nil, errFakeOffline
	}
	var authed string
	if mode.Only != nil {
		s.onlyConnects++
		fp := ssh.FingerprintSHA256(mode.Only.PublicKey())
		if s.FailVerify || s.onlyConnects == s.FailVerifyN {
			s.faultRejected[fp] = true
			return nil, nil, errors.New("fake: verification connection rejected")
		}
		if !s.AlsoAccept[fp] && (s.missing || !presentFingerprints(s.data)[fp]) || s.Reject[fp] {
			return nil, nil, fmt.Errorf("fake: %s: permission denied (publickey)", hostID)
		}
		delete(s.faultRejected, fp) // it works again
		authed = fp
	} else {
		s.defaultConnects++
		for _, k := range append(append([]ssh.PublicKey(nil), n.held...), extra...) {
			if fp := ssh.FingerprintSHA256(k); s.accepts(fp) && !slices.Contains(mode.Exclude, fp) {
				authed = fp
				break
			}
		}
		if authed == "" {
			return nil, nil, fmt.Errorf("fake: %s: permission denied (publickey)", hostID)
		}
		s.defaultAuthed = append(s.defaultAuthed, authed)
	}

	n.nextSession++
	sess := &fakeSession{net: n, srv: s, id: n.nextSession, authed: authed, edit: mode.Only == nil, done: make(chan struct{})}
	switch {
	case mode.Only != nil:
		sess.signer = mode.Only
	case !s.NoAuthedSigner:
		sess.signer = n.signers[authed]
	}
	s.sessions = append(s.sessions, sess)
	var hook func()
	if sess.edit {
		n.openEdit++
		n.maxOpenEdit = max(n.maxOpenEdit, n.openEdit)
	} else if s.OnVerified != nil {
		f, nth := s.OnVerified, s.onlyConnects
		hook = func() { f(nth) }
	}
	return sess, hook, nil
}

// presentFingerprints returns the fingerprints of the keys in data. A
// symlinked file is still honoured by sshd, so the fake keeps its keys in
// data and they count.
func presentFingerprints(data []byte) map[string]bool {
	present := map[string]bool{}
	for _, l := range authkeys.Parse(data).Lines {
		if l.IsKey {
			present[l.Fingerprint] = true
		}
	}
	return present
}

// accepts reports whether s lets the key with fingerprint fp log in: it is
// in the file and the fault hooks have not rejected it. Called with the
// lock held.
func (s *fakeServer) accepts(fp string) bool {
	return (s.AlsoAccept[fp] || !s.missing && presentFingerprints(s.data)[fp]) && !s.faultRejected[fp] && !s.Reject[fp]
}

// invariantHolds reports whether at least one of held is accepted by s.
func (s *fakeServer) invariantHolds(held []ssh.PublicKey) bool {
	for _, k := range held {
		if s.accepts(ssh.FingerprintSHA256(k)) {
			return true
		}
	}
	return false
}

// acceptsAnyFP is invariantHolds for fingerprints.
func (s *fakeServer) acceptsAnyFP(fps map[string]bool) bool {
	for fp := range fps {
		if s.accepts(fp) {
			return true
		}
	}
	return false
}

// goOffline drops the server: every open session fails from now on.
// Called with the lock held.
func (s *fakeServer) goOffline() {
	s.offline = true
	for _, sess := range s.sessions {
		sess.dropped = true
	}
}

// fakeSession is one connection to a fakeServer.
type fakeSession struct {
	net     *fakeNet
	srv     *fakeServer
	id      int
	authed  string
	signer  ssh.Signer
	edit    bool
	closed  bool
	dropped bool
	done    chan struct{}
}

func (f *fakeSession) AuthedWith() string       { return f.authed }
func (f *fakeSession) AuthedSigner() ssh.Signer { return f.signer }

// fakeDefaultVersion is the SSH version string of a fake server without
// one of its own.
const fakeDefaultVersion = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"

func (f *fakeSession) ServerVersion() string {
	f.net.mu.Lock()
	defer f.net.mu.Unlock()
	if f.srv.version == "" {
		return fakeDefaultVersion
	}
	return f.srv.version
}

func (f *fakeSession) Close() error {
	f.net.mu.Lock()
	defer f.net.mu.Unlock()
	if f.closed {
		return nil
	}
	f.closed = true
	close(f.done)
	if f.edit {
		f.net.openEdit--
	}
	return nil
}

// usable reports an error if the session can no longer be used. Called
// with the lock held.
func (f *fakeSession) usable(ctx context.Context) error {
	switch {
	case f.closed:
		return errors.New("fake: session is closed")
	case f.dropped:
		return errFakeOffline
	}
	return ctx.Err()
}

func (f *fakeSession) ReadAuthorizedKeys(ctx context.Context) ([]byte, remote.FileInfo, error) {
	f.net.mu.Lock()
	hang := f.srv.HangReads
	f.net.mu.Unlock()
	if hang {
		select {
		case <-ctx.Done():
			return nil, remote.FileInfo{}, ctx.Err()
		case <-f.done:
			return nil, remote.FileInfo{}, errors.New("fake: session is closed")
		}
	}

	f.net.mu.Lock()
	if err := f.usable(ctx); err != nil {
		f.net.mu.Unlock()
		return nil, remote.FileInfo{}, err
	}
	if f.srv.symlink {
		f.net.mu.Unlock()
		return nil, remote.FileInfo{Exists: true, IsSymlink: true, Mode: 0o777}, nil
	}
	if f.srv.missing {
		f.net.mu.Unlock()
		return nil, remote.FileInfo{}, nil
	}
	data, info := bytes.Clone(f.srv.data), remote.FileInfo{Exists: true, Mode: f.srv.mode}
	f.srv.reads++
	hook, n := f.srv.OnRead, f.srv.reads
	f.net.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	return data, info, nil
}

func (f *fakeSession) WriteAuthorizedKeys(ctx context.Context, data []byte, mode fs.FileMode) error {
	f.net.mu.Lock()
	if err := f.usable(ctx); err != nil {
		f.net.mu.Unlock()
		return err
	}
	s := f.srv
	s.writeCalls++
	if s.writeCalls == s.FailWriteN {
		hook, n := s.OnFailedWrite, s.writeCalls
		f.net.mu.Unlock()
		if hook != nil {
			hook(n)
		}
		return errors.New("fake: injected write failure")
	}
	if s.symlink {
		f.net.mu.Unlock()
		return fmt.Errorf("write %s: %w", remote.AuthorizedKeysPath, remote.ErrSymlink)
	}
	s.mode = mode
	if s.writeCalls == s.LateWriteN {
		late, unknown, fails := bytes.Clone(data), s.LateUnknown, s.LateFails
		landAt := time.Now().Add(s.LateDelay)
		f.net.late.Add(1)
		f.net.mu.Unlock()
		<-ctx.Done()
		pe, settle := remote.NewPendingWriteError(ctx.Err())
		go func() {
			defer f.net.late.Done()
			time.Sleep(time.Until(landAt))
			if fails {
				settle(false, true)
				return
			}
			f.net.with(func() { s.apply(f.net, f.id, late) })
			settle(!unknown, !unknown)
		}()
		return fmt.Errorf("write %s: %w", remote.AuthorizedKeysPath, pe)
	}
	n := s.apply(f.net, f.id, data)
	hook := s.OnWrite
	f.net.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	return nil
}

// apply replaces the file with data on behalf of session id, checks the
// invariant and returns the write number. Called with the lock held.
func (s *fakeServer) apply(n *fakeNet, id int, data []byte) int {
	s.data = bytes.Clone(data)
	s.missing = false
	s.writes = append(s.writes, fakeWrite{session: id, data: bytes.Clone(data)})
	if !n.noInvariant && !s.invariantHolds(n.invariant) {
		s.violations = append(s.violations, fmt.Sprintf("write %d left no held key in the file:\n%s", len(s.writes), data))
	}
	w := len(s.writes)
	if (s.DropAfterAdd && w == 1) || w == s.DropAfterWriteN {
		s.goOffline()
	}
	return w
}

func (f *fakeSession) Backup(ctx context.Context, ts string) (string, error) {
	f.net.mu.Lock()
	defer f.net.mu.Unlock()
	if err := f.usable(ctx); err != nil {
		return "", err
	}
	if f.srv.BackupErr != nil {
		return "", f.srv.BackupErr
	}
	p := remote.AuthorizedKeysPath + ".rossh-" + ts
	if _, ok := f.srv.backups[p]; ok {
		return "", fmt.Errorf("backup to %s: %w", p, fs.ErrExist)
	}
	f.srv.backups[p] = bytes.Clone(f.srv.data)
	return p, nil
}

func (f *fakeSession) Remove(ctx context.Context, p string) error {
	f.net.mu.Lock()
	defer f.net.mu.Unlock()
	if err := f.usable(ctx); err != nil {
		return err
	}
	if !strings.HasPrefix(p, remote.AuthorizedKeysPath+".rossh-") {
		return fmt.Errorf("remove: refusing %q", p)
	}
	if _, ok := f.srv.backups[p]; !ok {
		return fmt.Errorf("remove %s: %w", p, fs.ErrNotExist)
	}
	delete(f.srv.backups, p)
	return nil
}

func (f *fakeSession) Ping(ctx context.Context) error {
	f.net.mu.Lock()
	defer f.net.mu.Unlock()
	return f.usable(ctx)
}
