package accounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sort"
	"sync"
	"time"
)

// KeyRemoval records one attempt to remove an SSH key from a Git hosting
// account, made from rossh. It holds IDs, titles and fingerprints only,
// never a token.
type KeyRemoval struct {
	ID          string    `json:"id"`
	At          time.Time `json:"at"`
	AccountID   string    `json:"accountId"`
	AccountName string    `json:"accountName"`
	Provider    Provider  `json:"provider"`
	KeyID       string    `json:"keyId"`
	KeyTitle    string    `json:"keyTitle"`
	Fingerprint string    `json:"fingerprint"`
	// Outcome is the gitprov.RemovalOutcome: "removed", "already_gone",
	// "refused" or "failed".
	Outcome string `json:"outcome"`
	// Error explains a refused or failed removal.
	Error string `json:"error,omitempty"`
}

// MaxKeyRemovals bounds the records a RemovalLog keeps; the oldest are
// dropped first.
const MaxKeyRemovals = 500

// RemovalLog keeps KeyRemoval records as JSON in a file at Path
// (<DataDir>/key-removals.json). A missing file holds no records. It is a
// file of its own, so rotation job files are unchanged. Writers in other
// rossh processes must be excluded by the caller (a cross-process lock).
type RemovalLog struct {
	Path string
}

type removalFile struct {
	Version  int          `json:"version"`
	Removals []KeyRemoval `json:"removals"`
}

var removalMu sync.Mutex

func (l *RemovalLog) load() ([]KeyRemoval, error) {
	data, err := os.ReadFile(l.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read key removal history: %w", err)
	}
	var f removalFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("read key removal history %s: %w", l.Path, err)
	}
	return f.Removals, nil
}

// Append adds r (its ID and time are set when empty) and returns it as
// stored.
func (l *RemovalLog) Append(r KeyRemoval) (KeyRemoval, error) {
	if r.ID == "" {
		id, err := newID()
		if err != nil {
			return r, err
		}
		r.ID = id
	}
	if r.At.IsZero() {
		r.At = time.Now()
	}
	r.At = r.At.UTC().Truncate(time.Second)
	removalMu.Lock()
	defer removalMu.Unlock()
	list, err := l.load()
	if err != nil {
		return r, err
	}
	list = append(list, r)
	if n := len(list) - MaxKeyRemovals; n > 0 {
		list = list[n:]
	}
	data, err := json.MarshalIndent(removalFile{Version: 1, Removals: list}, "", "  ")
	if err != nil {
		return r, err
	}
	if err := writeAtomic(l.Path, append(data, '\n')); err != nil {
		return r, fmt.Errorf("write key removal history: %w", err)
	}
	return r, nil
}

// List returns the records, newest first.
func (l *RemovalLog) List() ([]KeyRemoval, error) {
	removalMu.Lock()
	list, err := l.load()
	removalMu.Unlock()
	if err != nil {
		return nil, err
	}
	slices.Reverse(list) // the file is oldest first
	sort.SliceStable(list, func(i, j int) bool { return list[i].At.After(list[j].At) })
	return list, nil
}
