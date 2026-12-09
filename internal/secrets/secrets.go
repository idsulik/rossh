// Package secrets keeps API tokens for the provider accounts configured in
// rossh.
//
// Tokens live in the operating system's secret store (macOS Keychain,
// Windows Credential Manager, the Secret Service on Linux) under service
// Service and key "<provider>:<account ID>". When no secret store is
// available, a token is kept in memory until rossh quits and has to be
// entered again on the next launch.
//
// A token is never written to rossh's own files, logged, or put into an
// error message.
package secrets

import (
	"errors"
	"strings"
	"sync"
)

// Service is the service name of every rossh entry in the OS secret store.
const Service = "rossh"

var (
	// ErrNotFound is returned when no token is stored under a key.
	ErrNotFound = errors.New("no token is stored")
	// ErrUnavailable wraps failures of the OS secret store.
	ErrUnavailable = errors.New("the system secret store is not available")
)

// Key returns the secret store key of an account: "<provider>:<account ID>".
func Key(provider, accountID string) string {
	return provider + ":" + accountID
}

// Store is a place that holds secrets by key.
type Store interface {
	// Get returns the secret stored under key, or ErrNotFound.
	Get(key string) (string, error)
	// Set stores secret under key, replacing any previous one.
	Set(key, secret string) error
	// Delete removes the secret under key. A missing key is not an error.
	Delete(key string) error
}

// Memory is a Store that keeps secrets in memory only. The zero value is
// ready to use.
type Memory struct {
	mu sync.Mutex
	m  map[string]string
}

// Get implements Store.
func (s *Memory) Get(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[key]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// Set implements Store.
func (s *Memory) Set(key, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]string{}
	}
	s.m[key] = secret
	return nil
}

// Delete implements Store.
func (s *Memory) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// Location says where a token is kept.
type Location string

const (
	// LocationNone: no token is stored.
	LocationNone Location = "none"
	// LocationStore: the token is in the OS secret store.
	LocationStore Location = "store"
	// LocationMemory: the token is kept in memory until rossh quits,
	// because the OS secret store is not available.
	LocationMemory Location = "memory"
)

// Manager stores tokens in a persistent store (normally the OS secret
// store) and falls back to memory when that store fails. Tokens read from
// the persistent store are cached in memory for the session. It is safe for
// concurrent use.
type Manager struct {
	// Persistent is the OS secret store. Nil means there is none, and
	// every token is kept in memory only.
	Persistent Store

	mu     sync.Mutex
	cache  map[string]string   // tokens known in this session
	where  map[string]Location // where each cached token lives
	failed bool                // the persistent store failed at least once
}

// NewManager returns a Manager backed by persistent (nil for memory only).
func NewManager(persistent Store) *Manager {
	return &Manager{Persistent: persistent}
}

func (m *Manager) remember(key, secret string, loc Location) {
	if m.cache == nil {
		m.cache = map[string]string{}
		m.where = map[string]Location{}
	}
	m.cache[key], m.where[key] = secret, loc
}

// Set stores secret under key and reports where it was kept: the OS secret
// store, or memory when that store is missing or fails.
func (m *Manager) Set(key, secret string) (Location, error) {
	if secret == "" {
		return LocationNone, errors.New("the token is empty")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Persistent != nil {
		if err := m.Persistent.Set(key, secret); err == nil {
			m.remember(key, secret, LocationStore)
			return LocationStore, nil
		}
		m.failed = true
	}
	m.remember(key, secret, LocationMemory)
	return LocationMemory, nil
}

// Get returns the token stored under key and where it is kept. It returns
// ErrNotFound when there is none; if the OS secret store fails, the error
// wraps ErrUnavailable. Errors never contain a token.
func (m *Manager) Get(key string) (string, Location, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.cache[key]; ok {
		return v, m.where[key], nil
	}
	if m.Persistent == nil {
		return "", LocationNone, ErrNotFound
	}
	v, err := m.Persistent.Get(key)
	switch {
	case err == nil && v != "":
		m.remember(key, v, LocationStore)
		return v, LocationStore, nil
	case err == nil, errors.Is(err, ErrNotFound):
		return "", LocationNone, ErrNotFound
	default:
		m.failed = true
		return "", LocationNone, ErrUnavailable
	}
}

// Delete removes the token under key from memory and from the OS secret
// store.
func (m *Manager) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.cache, key)
	delete(m.where, key)
	if m.Persistent == nil {
		return nil
	}
	if err := m.Persistent.Delete(key); err != nil && !errors.Is(err, ErrNotFound) {
		return ErrUnavailable
	}
	return nil
}

// Available reports whether the OS secret store is in use: there is one
// and it has not failed in this session.
func (m *Manager) Available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Persistent != nil && !m.failed
}

// Redact replaces every occurrence of each non-empty secret in s with
// "[redacted]". It is a last line of defence for text that might quote a
// token, such as an error body returned by a provider.
func Redact(s string, secrets ...string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	return s
}
