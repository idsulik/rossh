// Package hostkeys enforces known_hosts for every SSH connection rossh makes.
//
// A host whose key is listed is accepted. A host that is not listed at all is
// shown to the user, and its key is appended to known_hosts only after the
// user explicitly trusts it. A host listed with a different key, or a revoked
// key, is a hard stop: the user is never asked and there is no override.
package hostkeys

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// PromptFunc asks the user whether to trust key for host, which is shown in
// known_hosts form ("example.com" or "[example.com]:2222"). It must honor ctx.
type PromptFunc func(ctx context.Context, host string, key ssh.PublicKey) (trust bool, err error)

// Verifier checks host keys against known_hosts files.
//
// Host certificates are not supported: @cert-authority lines are ignored, so
// a host covered only by one is treated as unknown. @revoked lines are
// honored.
type Verifier struct {
	// Files are the user's known_hosts files (UserKnownHostsFile), in order.
	// Missing files are treated as empty. New entries are appended to the
	// first file, which is created (with its directory) if needed.
	Files []string
	// GlobalFiles are system-wide known_hosts files (GlobalKnownHostsFile).
	// They are always consulted, even when Files is replaced for a host, and
	// never written to.
	GlobalFiles []string
	// Prompt asks the user about unknown hosts. A nil Prompt rejects every
	// unknown host.
	Prompt PromptFunc
	// Hold, if set, is called before the callback starts waiting for the
	// user: first for another connection's prompt to finish, then for Prompt.
	// The returned release function is called when the wait is over. A
	// connection timer can be paused this way. If Hold returns an error, the
	// connection is no longer usable: the user is not asked and the error is
	// returned.
	Hold func() (release func(), err error)
}

// ErrHostKeyMismatch is returned when known_hosts lists the host with a
// different key. It is never resolved by prompting.
var ErrHostKeyMismatch = errors.New("host key mismatch")

// ErrHostKeyRejected is returned when the user declines to trust an unknown
// host key, or when there is no way to ask.
var ErrHostKeyRejected = errors.New("host key not trusted by user")

// appendLock serializes the check-prompt-append sequence for unknown hosts
// across all verifiers in the process, so concurrent connections to the same
// new host ask once and never interleave writes to a known_hosts file.
var appendLock = make(chan struct{}, 1)

// Callback returns an ssh.HostKeyCallback that enforces known_hosts. ctx is
// passed to Prompt and bounds the wait for another pending prompt.
func (v *Verifier) Callback(ctx context.Context) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		remote = tcpAddr(remote)
		known, err := v.check(hostname, remote, key)
		if err != nil || known {
			return err
		}

		host := knownhosts.Normalize(hostname)
		if v.Prompt == nil {
			return fmt.Errorf("%w: %s is not in known_hosts (%s %s)",
				ErrHostKeyRejected, host, key.Type(), ssh.FingerprintSHA256(key))
		}

		if v.Hold != nil {
			release, err := v.Hold()
			if err != nil {
				return err
			}
			defer release()
		}

		select {
		case appendLock <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		defer func() { <-appendLock }()
		if err := ctx.Err(); err != nil {
			return err
		}

		// Another connection may have added the host while this one waited.
		known, err = v.check(hostname, remote, key)
		if err != nil || known {
			return err
		}

		trust, err := v.Prompt(ctx, host, key)
		if err != nil {
			return fmt.Errorf("confirm host key for %s: %w", host, err)
		}
		if !trust {
			return fmt.Errorf("%w: %s (%s %s)", ErrHostKeyRejected, host, key.Type(), ssh.FingerprintSHA256(key))
		}
		return v.appendEntry(host, key)
	}
}

// HostKeyAlgorithms returns the host key algorithms matching the key types
// that known_hosts lists for hostport ("host:port"), or nil when the host is
// not listed. Restricting the handshake to these algorithms makes the server
// present the key that is on file instead of another of its keys, which would
// otherwise look like a mismatch.
func (v *Verifier) HostKeyAlgorithms(hostport string) []string {
	db, err := v.load()
	if err != nil || db == nil {
		return nil
	}
	var algos []string
	seen := map[string]bool{}
	for _, k := range db.keysFor(hostport) {
		for _, a := range algorithmsForKeyType(k.Key.Type()) {
			if !seen[a] {
				seen[a] = true
				algos = append(algos, a)
			}
		}
	}
	return algos
}

// check reports whether key is the known key for hostname. It returns
// (false, nil) only when known_hosts has no plain entry for the host.
func (v *Verifier) check(hostname string, remote net.Addr, key ssh.PublicKey) (bool, error) {
	db, err := v.load()
	if err != nil {
		return false, err
	}
	if db == nil {
		return false, nil
	}

	// The full check is run only for what it reports besides a plain
	// match or mismatch: a revoked key, or an unexpected failure.
	if err := db.callback(hostname, remote, key); err != nil {
		var revoked *knownhosts.RevokedError
		if errors.As(err, &revoked) {
			return false, fmt.Errorf("host key %s %s for %s is revoked in %s:%d",
				key.Type(), ssh.FingerprintSHA256(key), knownhosts.Normalize(hostname),
				revoked.Revoked.Filename, revoked.Revoked.Line)
		}
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return false, fmt.Errorf("check known_hosts for %s: %w", knownhosts.Normalize(hostname), err)
		}
	}

	want := db.keysFor(hostname)
	if len(want) == 0 {
		return false, nil
	}
	for _, w := range want {
		if bytes.Equal(w.Key.Marshal(), key.Marshal()) {
			return true, nil
		}
	}
	var on []string
	for _, w := range want {
		on = append(on, fmt.Sprintf("%s %s (%s:%d)", w.Key.Type(), ssh.FingerprintSHA256(w.Key), w.Filename, w.Line))
	}
	return false, fmt.Errorf("%w: %s presented %s key %s, but known_hosts lists %s; "+
		"the host may have been reinstalled or the connection may be intercepted",
		ErrHostKeyMismatch, knownhosts.Normalize(hostname), key.Type(), ssh.FingerprintSHA256(key),
		strings.Join(on, ", "))
}

// hostDB is the parsed content of the known_hosts files.
type hostDB struct {
	callback ssh.HostKeyCallback
	// caLines are the @cert-authority entries, which knownhosts reports
	// alongside plain host keys.
	caLines map[lineRef]bool
}

type lineRef struct {
	file string
	line int
}

// keysFor returns the plain host keys listed for hostname ("host:port"),
// leaving out @cert-authority entries.
func (db *hostDB) keysFor(hostname string) []knownhosts.KnownKey {
	var keyErr *knownhosts.KeyError
	if !errors.As(db.callback(hostname, placeholderAddr, probeKey{}), &keyErr) {
		return nil
	}
	var out []knownhosts.KnownKey
	for _, k := range keyErr.Want {
		if !db.caLines[lineRef{k.Filename, k.Line}] {
			out = append(out, k)
		}
	}
	return out
}

// load reads the known_hosts files that exist, user files first. It returns
// nil when none exist. Files are reread on every call so entries appended by
// this or another process are seen.
func (v *Verifier) load() (*hostDB, error) {
	var files []string
	seen := map[string]bool{}
	for _, f := range append(append([]string(nil), v.Files...), v.GlobalFiles...) {
		if seen[f] {
			continue
		}
		seen[f] = true
		if _, err := os.Stat(f); err == nil {
			files = append(files, f)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
	}
	if len(files) == 0 {
		return nil, nil
	}
	cb, err := knownhosts.New(files...)
	if err != nil {
		return nil, fmt.Errorf("known_hosts: %w", err)
	}
	db := &hostDB{callback: cb, caLines: map[lineRef]bool{}}
	for _, f := range files {
		if err := db.findCALines(f); err != nil {
			return nil, fmt.Errorf("known_hosts: %w", err)
		}
	}
	return db, nil
}

// findCALines records the @cert-authority lines of file, numbering lines the
// way knownhosts does.
func (db *hostDB) findCALines(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		fields := strings.Fields(sc.Text())
		if len(fields) > 0 && fields[0] == "@cert-authority" {
			db.caLines[lineRef{file, n}] = true
		}
	}
	return sc.Err()
}

// appendEntry adds host and key to the first known_hosts file, hashing the
// hostname if the file already contains hashed entries.
func (v *Verifier) appendEntry(host string, key ssh.PublicKey) error {
	if len(v.Files) == 0 {
		return errors.New("known_hosts: no file to record the trusted host key in")
	}
	file := v.Files[0]

	existing, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("known_hosts: %w", err)
	}
	name := host
	if hasHashedEntries(existing) {
		name = knownhosts.HashHostname(host)
	}
	line := knownhosts.Line([]string{name}, key) + "\n"
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		line = "\n" + line
	}

	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	if _, err := f.WriteString(line); err != nil {
		f.Close()
		return fmt.Errorf("known_hosts: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	return nil
}

// hasHashedEntries reports whether any entry in a known_hosts file uses a
// hashed hostname.
func hasHashedEntries(data []byte) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		fields := strings.Fields(string(line))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		hosts := fields[0]
		if strings.HasPrefix(hosts, "@") {
			if len(fields) < 2 {
				continue
			}
			hosts = fields[1]
		}
		if strings.HasPrefix(hosts, "|1|") {
			return true
		}
	}
	return false
}

// algorithmsForKeyType maps a known_hosts key type to the host key algorithms
// that produce it.
func algorithmsForKeyType(t string) []string {
	if t == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{t}
}

// placeholderAddr stands in for remote addresses that are not host:port
// pairs. knownhosts prefers the hostname, so its value never matters.
var placeholderAddr = &net.TCPAddr{IP: net.IPv4zero, Port: 0}

// tcpAddr returns remote if it is a host:port address, else placeholderAddr.
// Connections tunneled through a jump host or test pipes do not have one.
func tcpAddr(remote net.Addr) net.Addr {
	if remote != nil {
		if _, _, err := net.SplitHostPort(remote.String()); err == nil {
			return remote
		}
	}
	return placeholderAddr
}

// probeKey is a public key that matches no known_hosts entry. Checking it
// yields the list of keys on file for a host.
type probeKey struct{}

func (probeKey) Type() string                        { return "rossh-probe" }
func (probeKey) Marshal() []byte                     { return []byte("\x00rossh-probe") }
func (probeKey) Verify([]byte, *ssh.Signature) error { return errors.New("probe key") }
