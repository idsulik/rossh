package secrets

import (
	"errors"
	"strings"
	"testing"
)

// failingStore is a persistent store that always fails, like a Linux
// desktop without a Secret Service. Its errors quote the secret, so the
// tests can check that Manager never passes them on.
type failingStore struct{ calls int }

func (f *failingStore) Get(key string) (string, error) {
	f.calls++
	return "", errors.New("dbus: no such service")
}

func (f *failingStore) Set(key, secret string) error {
	f.calls++
	return errors.New("cannot store " + secret)
}

func (f *failingStore) Delete(key string) error {
	f.calls++
	return errors.New("dbus: no such service")
}

func TestKeyFormat(t *testing.T) {
	if got := Key("github", "a1b2"); got != "github:a1b2" {
		t.Fatalf("Key = %q, want github:a1b2", got)
	}
}

func TestMemoryStore(t *testing.T) {
	var m Memory
	if _, err := m.Get("k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get on empty store: err = %v, want ErrNotFound", err)
	}
	if err := m.Set("k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, err := m.Get("k"); err != nil || v != "v" {
		t.Fatalf("Get = %q, %v", v, err)
	}
	if err := m.Delete("k"); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("k"); err != nil {
		t.Fatalf("deleting a missing key: %v", err)
	}
	if _, err := m.Get("k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete: err = %v", err)
	}
}

func TestManagerUsesPersistentStore(t *testing.T) {
	persistent := &Memory{}
	m := NewManager(persistent)
	loc, err := m.Set("github:1", "tok-123")
	if err != nil || loc != LocationStore {
		t.Fatalf("Set = %v, %v; want store", loc, err)
	}
	if v, _ := persistent.Get("github:1"); v != "tok-123" {
		t.Fatalf("persistent store holds %q", v)
	}
	// A new manager (a new session) reads it from the persistent store.
	m2 := NewManager(persistent)
	v, loc, err := m2.Get("github:1")
	if err != nil || v != "tok-123" || loc != LocationStore {
		t.Fatalf("Get = %q, %v, %v", v, loc, err)
	}
	if !m2.Available() {
		t.Fatal("Available = false with a working store")
	}
	if err := m2.Delete("github:1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m2.Get("github:1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get after Delete: %v", err)
	}
	if _, err := persistent.Get("github:1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("Delete left the token in the persistent store")
	}
}

func TestManagerFallsBackToMemory(t *testing.T) {
	f := &failingStore{}
	m := NewManager(f)
	loc, err := m.Set("gitlab:9", "glpat-secret")
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if loc != LocationMemory {
		t.Fatalf("Set location = %v, want memory", loc)
	}
	v, loc, err := m.Get("gitlab:9")
	if err != nil || v != "glpat-secret" || loc != LocationMemory {
		t.Fatalf("Get = %q, %v, %v", v, loc, err)
	}
	if m.Available() {
		t.Fatal("Available = true after the store failed")
	}

	// Another key: the store fails, and the error says so without detail.
	_, _, err = m.Get("gitlab:other")
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get of unknown key with failing store: %v, want ErrUnavailable", err)
	}
	if err := m.Delete("gitlab:9"); err == nil || strings.Contains(err.Error(), "glpat-secret") {
		t.Fatalf("Delete error = %v", err)
	}
	// The memory copy is gone even though the store failed.
	if _, _, err := m.Get("gitlab:9"); err == nil {
		t.Fatal("token still readable after Delete")
	}
}

func TestManagerWithoutPersistentStore(t *testing.T) {
	m := NewManager(nil)
	if _, _, err := m.Get("x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get: %v", err)
	}
	loc, err := m.Set("x", "y")
	if err != nil || loc != LocationMemory {
		t.Fatalf("Set = %v, %v", loc, err)
	}
	if _, err := m.Set("x", ""); err == nil {
		t.Fatal("empty token accepted")
	}
	if m.Available() {
		t.Fatal("Available without a store")
	}
}

func TestRedact(t *testing.T) {
	got := Redact("token ghp_abc in ghp_abc!", "ghp_abc", "")
	if got != "token [redacted] in [redacted]!" {
		t.Fatalf("Redact = %q", got)
	}
}
