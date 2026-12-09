// Package probe logs in to each host once, reads its authorized_keys and
// matches the keys found there against the local keys, producing a
// key-to-host matrix.
//
// A host is never probed with one login attempt per local key: that would
// trip MaxAuthTries and intrusion detection such as fail2ban. Instead the
// full credential chain is offered in a single connection, and the
// fingerprints in authorized_keys tell which local keys the host trusts.
package probe

import (
	"context"
	"errors"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

// DefaultWorkers is the number of hosts probed in parallel when Run is given
// a non-positive worker count.
const DefaultWorkers = 8

// Reasons reported in HostResult.Unsupported.
const (
	ReasonSymlink      = "~/.ssh/authorized_keys is a symbolic link; rossh does not modify symlinked files"
	ReasonNotRegular   = "~/.ssh/authorized_keys is not a regular file"
	ReasonForeignOwner = "~/.ssh/authorized_keys is owned by another user; rossh does not modify it"
	ReasonKeyNotInFile = "authenticated key not found in ~/.ssh/authorized_keys — custom AuthorizedKeysFile?"
	ReasonNoKey        = "the server accepted the login without a key, so rossh cannot tell which key it trusts"
	ReasonProxyCommand = "uses ProxyCommand, which rossh does not support"
)

// HostResult is the outcome of probing one host.
type HostResult struct {
	HostID    string `json:"hostId"`
	Reachable bool   `json:"reachable"`
	// AuthedWith is the fingerprint of the key that authenticated.
	AuthedWith string `json:"authedWith"`
	// TrustedLocal lists the fingerprints of local keys present in
	// authorized_keys, in the order of the local keys.
	TrustedLocal []string `json:"trustedLocal"`
	// UnknownKeys counts the distinct keys in authorized_keys that are not
	// present locally.
	UnknownKeys int `json:"unknownKeys"`
	// Unsupported is the reason rossh cannot rotate keys on this host, or
	// "" if it can.
	Unsupported string `json:"unsupported"`
	Error       string `json:"error"`
	// ErrorKind classifies Error (see ErrorKindOf). It is "" when there is
	// no error and for unsupported hosts, which report Unsupported instead.
	ErrorKind string `json:"errorKind"`
	// Keys lists every key line in authorized_keys, in file order, whoever
	// it belongs to. It is empty when the file could not be read.
	Keys []KeyEntry `json:"keys"`
	// ServerVersion is the SSH version string the server sent, such as
	// "SSH-2.0-OpenSSH_9.6p1", or "" if the login did not get that far.
	ServerVersion string `json:"serverVersion"`
}

// KeyEntry describes one key line of authorized_keys. It holds the public
// key's fingerprint and metadata only.
type KeyEntry struct {
	Fingerprint string `json:"fingerprint"`
	// Type is the key family ("ed25519", "rsa", "ecdsa"), prefixed with
	// "sk-" for hardware-backed keys, or the SSH algorithm name for other
	// key types.
	Type string `json:"type"`
	Bits int    `json:"bits"`
	// Comment is the line's trailing comment, often user@host.
	Comment string `json:"comment"`
	// Options is the exact options text, such as `from="10.0.0.0/8",no-pty`,
	// or "".
	Options string `json:"options"`
	// Line is the exact text of the line, without its line ending. Public
	// keys only; it lets a rotation preview show the lines that change.
	Line string `json:"line"`
}

// KeyEntries describes the key lines of an authorized_keys file.
func KeyEntries(data []byte) []KeyEntry {
	out := []KeyEntry{}
	for _, l := range authkeys.Parse(data).Lines {
		if !l.IsKey || l.Key == nil {
			continue
		}
		out = append(out, KeyEntry{
			Fingerprint: l.Fingerprint,
			Type:        KeyTypeName(l.Key),
			Bits:        keyBits(l.Key),
			Comment:     l.Comment,
			Options:     l.Options,
			Line:        l.Raw,
		})
	}
	return out
}

// KeyTypeName names the family of pub as KeyEntry.Type does.
func KeyTypeName(pub ssh.PublicKey) string {
	t, _, hardware := keys.Classify(pub)
	if t == keys.KeyUnsupported {
		return pub.Type()
	}
	if hardware {
		return "sk-" + string(t)
	}
	return string(t)
}

func keyBits(pub ssh.PublicKey) int {
	_, bits, _ := keys.Classify(pub)
	return bits
}

// Matrix is the result of a probe run.
type Matrix struct {
	Keys  []keys.LocalKey `json:"keys"`
	Hosts []HostResult    `json:"hosts"`
}

// open connects to a host and reads its authorized_keys. Tests replace it;
// nil means the real implementation, which dials with Run's Dialer. An
// error that occurs after login must be wrapped in a *ReadError so the host
// counts as reachable.
var open func(ctx context.Context, h inventory.Host) (opened, error)

// opened is what open learned from a host.
type opened struct {
	authedWith    string
	serverVersion string
	data          []byte
	info          remote.FileInfo
}

// ReadError reports a failure that happened after a successful login, while
// reading authorized_keys.
type ReadError struct {
	AuthedWith    string
	ServerVersion string
	Err           error
}

func (e *ReadError) Error() string { return e.Err.Error() }
func (e *ReadError) Unwrap() error { return e.Err }

// Run probes hosts with at most workers connections in flight (DefaultWorkers
// if workers <= 0) and returns the matrix with results in the order of
// hosts. Each distinct endpoint is dialed once: a host whose DuplicateOf
// names another host of the group, and any later host sharing that
// original, copies the result of the first one dialed. onResult, if not
// nil, is called once per host as results arrive, never concurrently.
//
// Hosts not yet started when ctx is cancelled report ctx's error.
func Run(ctx context.Context, hosts []inventory.Host, local []keys.LocalKey, d *sshclient.Dialer, workers int, onResult func(HostResult)) Matrix {
	if workers <= 0 {
		workers = DefaultWorkers
	}
	openHost := open
	if openHost == nil {
		openHost = func(ctx context.Context, h inventory.Host) (opened, error) {
			return dialAndRead(ctx, d, h)
		}
	}

	// Group hosts by their original: the first member of each group is
	// dialed, the others copy its result.
	type group struct{ members []int }
	var groups []*group
	byKey := map[string]*group{}
	for i, h := range hosts {
		key := h.DuplicateOf
		if key == "" {
			key = h.ID
		}
		g, ok := byKey[key]
		if !ok {
			g = &group{}
			byKey[key] = g
			groups = append(groups, g)
		}
		g.members = append(g.members, i)
	}

	results := make([]HostResult, len(hosts))
	var emitMu sync.Mutex
	emit := func(i int, r HostResult) {
		emitMu.Lock()
		defer emitMu.Unlock()
		results[i] = r
		if onResult != nil {
			onResult(r)
		}
	}

	jobs := make(chan *group)
	var wg sync.WaitGroup
	if workers > len(groups) {
		workers = len(groups)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for g := range jobs {
				first := g.members[0]
				r := probeHost(ctx, hosts[first], local, openHost)
				emit(first, r)
				for _, i := range g.members[1:] {
					dup := r
					dup.HostID = hosts[i].ID
					dup.TrustedLocal = append([]string(nil), r.TrustedLocal...)
					dup.Keys = append([]KeyEntry(nil), r.Keys...)
					emit(i, dup)
				}
			}
		}()
	}
	for _, g := range groups {
		jobs <- g
	}
	close(jobs)
	wg.Wait()

	return Matrix{Keys: local, Hosts: results}
}

// probeHost probes one host with a single connection.
func probeHost(ctx context.Context, h inventory.Host, local []keys.LocalKey, openHost func(context.Context, inventory.Host) (opened, error)) HostResult {
	r := HostResult{HostID: h.ID, TrustedLocal: []string{}, Keys: []KeyEntry{}}
	if h.Config.ProxyCommand != "" {
		r.Unsupported = ReasonProxyCommand
		return r
	}
	if err := ctx.Err(); err != nil {
		r.Error = err.Error()
		r.ErrorKind = ErrorKindOf(err)
		return r
	}

	o, err := openHost(ctx, h)
	authed, data, info := o.authedWith, o.data, o.info
	if err != nil {
		var re *ReadError
		if errors.As(err, &re) {
			r.Reachable = true
			r.AuthedWith = re.AuthedWith
			r.ServerVersion = re.ServerVersion
		}
		switch {
		case errors.Is(err, sshclient.ErrProxyCommandUnsupported):
			r.Unsupported = ReasonProxyCommand
		case errors.Is(err, remote.ErrSymlink):
			r.Unsupported = ReasonSymlink
		case errors.Is(err, remote.ErrNotRegular):
			r.Unsupported = ReasonNotRegular
		case errors.Is(err, remote.ErrForeignOwner):
			r.Unsupported = ReasonForeignOwner
		}
		r.Error = err.Error()
		if r.Unsupported == "" {
			r.ErrorKind = ErrorKindOf(err)
		}
		return r
	}

	r.Reachable = true
	r.AuthedWith = authed
	r.ServerVersion = o.serverVersion
	if info.IsSymlink {
		r.Unsupported = ReasonSymlink
		return r
	}

	r.Keys = KeyEntries(data)
	present := map[string]bool{}
	for _, k := range r.Keys {
		present[k.Fingerprint] = true
	}
	localSet := map[string]bool{}
	for _, k := range local {
		if k.Fingerprint == "" || localSet[k.Fingerprint] {
			continue
		}
		localSet[k.Fingerprint] = true
		if present[k.Fingerprint] {
			r.TrustedLocal = append(r.TrustedLocal, k.Fingerprint)
		}
	}
	for fp := range present {
		if !localSet[fp] {
			r.UnknownKeys++
		}
	}

	switch {
	case authed == "":
		r.Unsupported = ReasonNoKey
	case !present[authed]:
		r.Unsupported = ReasonKeyNotInFile
	}
	return r
}

// dialAndRead opens one connection to h with the full credential chain,
// reads authorized_keys and closes the connection.
func dialAndRead(ctx context.Context, d *sshclient.Dialer, h inventory.Host) (opened, error) {
	if d == nil {
		return opened{}, errors.New("probe: no SSH dialer configured")
	}
	conn, err := d.Dial(ctx, h.Config, sshclient.AuthMode{})
	if err != nil {
		return opened{}, err
	}
	defer conn.Close()
	o := opened{authedWith: conn.AuthedWith}
	if conn.Client != nil {
		o.serverVersion = string(conn.Client.ServerVersion())
	}

	// Bound the reads after login; the dialer bounds the login itself.
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = sshclient.DefaultTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rem, err := remote.Open(rctx, conn)
	if err != nil {
		return o, &ReadError{AuthedWith: conn.AuthedWith, ServerVersion: o.serverVersion, Err: err}
	}
	o.data, o.info, err = rem.ReadAuthorizedKeys(rctx)
	if err != nil {
		return o, &ReadError{AuthedWith: conn.AuthedWith, ServerVersion: o.serverVersion, Err: err}
	}
	return o, nil
}
