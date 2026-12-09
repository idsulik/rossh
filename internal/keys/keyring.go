package keys

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh"
)

// maxPassphraseAttempts is how many times Keyring asks for a passphrase
// before giving up on a key.
const maxPassphraseAttempts = 3

// PassphraseFunc asks the user for the passphrase of the key at privatePath.
// attempt starts at 1 and increases after each incorrect passphrase. The
// keyring zeroes the returned slice after use.
type PassphraseFunc func(ctx context.Context, privatePath string, attempt int) ([]byte, error)

// Keyring loads and caches signers by private key path, asking for
// passphrases through a PassphraseFunc when a key is encrypted. It is safe for
// concurrent use; concurrent requests for the same key share a single prompt.
type Keyring struct {
	mu      sync.Mutex
	signers map[string]ssh.Signer
	loading map[string]chan struct{} // per-path lock, held while loading
	ask     PassphraseFunc
}

// NewKeyring returns an empty keyring. ask may be nil, in which case
// encrypted keys fail with ErrPassphraseRequired unless registered with Put.
func NewKeyring(ask PassphraseFunc) *Keyring {
	return &Keyring{
		signers: make(map[string]ssh.Signer),
		loading: make(map[string]chan struct{}),
		ask:     ask,
	}
}

// Signer returns the cached signer for privatePath, loading it on first use.
// For an encrypted key it asks for the passphrase up to three times.
func (k *Keyring) Signer(ctx context.Context, privatePath string) (ssh.Signer, error) {
	path := filepath.Clean(privatePath)

	k.mu.Lock()
	if s, ok := k.signers[path]; ok {
		k.mu.Unlock()
		return s, nil
	}
	lock, ok := k.loading[path]
	if !ok {
		lock = make(chan struct{}, 1)
		k.loading[path] = lock
	}
	k.mu.Unlock()

	select {
	case lock <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-lock }()

	// Another caller may have loaded the key while this one waited.
	k.mu.Lock()
	s, ok := k.signers[path]
	k.mu.Unlock()
	if ok {
		return s, nil
	}

	s, err := k.load(ctx, path)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	k.signers[path] = s
	k.mu.Unlock()
	return s, nil
}

// load reads the key at path, prompting for its passphrase if needed.
func (k *Keyring) load(ctx context.Context, path string) (ssh.Signer, error) {
	s, err := LoadSigner(path, nil)
	if err == nil || !errors.Is(err, ErrPassphraseRequired) || k.ask == nil {
		return s, err
	}

	for attempt := 1; attempt <= maxPassphraseAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pw, err := k.ask(ctx, path, attempt)
		if err != nil {
			return nil, err
		}
		s, err = LoadSigner(path, pw)
		clear(pw)
		if err == nil {
			return s, nil
		}
		if !errors.Is(err, ErrWrongPassphrase) && !errors.Is(err, ErrPassphraseRequired) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%s: %w after %d attempts", path, ErrWrongPassphrase, maxPassphraseAttempts)
}

// PrivateKey reads and decrypts the private key at privatePath, asking for
// its passphrase up to three times if it is encrypted, for handing to an
// ssh-agent. The decrypted key is not cached.
func (k *Keyring) PrivateKey(ctx context.Context, privatePath string) (any, error) {
	path := filepath.Clean(privatePath)
	raw, err := LoadPrivateKey(path, nil)
	if err == nil || !errors.Is(err, ErrPassphraseRequired) || k.ask == nil {
		return raw, err
	}
	for attempt := 1; attempt <= maxPassphraseAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pw, err := k.ask(ctx, path, attempt)
		if err != nil {
			return nil, err
		}
		raw, err = LoadPrivateKey(path, pw)
		clear(pw)
		if err == nil {
			return raw, nil
		}
		if !errors.Is(err, ErrWrongPassphrase) && !errors.Is(err, ErrPassphraseRequired) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%s: %w after %d attempts", path, ErrWrongPassphrase, maxPassphraseAttempts)
}

// Put registers an in-memory signer for privatePath, such as a staged or
// archived key, replacing any cached signer.
func (k *Keyring) Put(privatePath string, s ssh.Signer) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.signers[filepath.Clean(privatePath)] = s
}

// Forget drops the cached signer for privatePath.
func (k *Keyring) Forget(privatePath string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.signers, filepath.Clean(privatePath))
}
