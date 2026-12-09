package inventory

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ManualHost is a host added in rossh rather than in ssh_config. Manual hosts
// are kept in rossh's own data file and never written to ~/.ssh/config.
type ManualHost struct {
	ID           string
	Alias        string
	HostName     string
	User         string
	Port         int
	IdentityFile string
	ProxyJump    string
}

// ManualStore persists manual hosts as JSON at Path, typically
// <DataDir>/hosts.json. A missing file holds no hosts.
type ManualStore struct{ Path string }

// manualFile is the on-disk format of the store.
type manualFile struct {
	Version int          `json:"version"`
	Hosts   []ManualHost `json:"hosts"`
}

const manualFileVersion = 1

// manualMu serializes read-modify-write cycles on manual stores within the
// process.
var manualMu sync.Mutex

// ErrManualHostNotFound is returned by Delete for an unknown ID.
var ErrManualHostNotFound = errors.New("manual host not found")

// List returns the manual hosts in the order they were added.
func (s *ManualStore) List() ([]ManualHost, error) {
	manualMu.Lock()
	defer manualMu.Unlock()
	return s.load()
}

// Save adds h, or replaces the stored host with the same ID, and returns it
// as stored. An empty ID is assigned a new random one.
func (s *ManualStore) Save(h ManualHost) (ManualHost, error) {
	h.Alias = strings.TrimSpace(h.Alias)
	h.HostName = strings.TrimSpace(h.HostName)
	h.User = strings.TrimSpace(h.User)
	h.IdentityFile = strings.TrimSpace(h.IdentityFile)
	h.ProxyJump = strings.TrimSpace(h.ProxyJump)
	if err := validate(h); err != nil {
		return ManualHost{}, err
	}

	manualMu.Lock()
	defer manualMu.Unlock()
	hosts, err := s.load()
	if err != nil {
		return ManualHost{}, err
	}
	if h.ID == "" {
		if h.ID, err = newID(); err != nil {
			return ManualHost{}, err
		}
	}
	replaced := false
	for i := range hosts {
		if hosts[i].ID == h.ID {
			hosts[i] = h
			replaced = true
			break
		}
	}
	if !replaced {
		hosts = append(hosts, h)
	}
	if err := s.store(hosts); err != nil {
		return ManualHost{}, err
	}
	return h, nil
}

// Delete removes the host with the given ID. An unknown ID yields an error
// wrapping ErrManualHostNotFound.
func (s *ManualStore) Delete(id string) error {
	manualMu.Lock()
	defer manualMu.Unlock()
	hosts, err := s.load()
	if err != nil {
		return err
	}
	for i := range hosts {
		if hosts[i].ID == id {
			hosts = append(hosts[:i], hosts[i+1:]...)
			return s.store(hosts)
		}
	}
	return fmt.Errorf("%w: %q", ErrManualHostNotFound, id)
}

// ReplaceIdentity points every manual host whose IdentityFile is oldPath at
// newPath instead. Paths are compared after expanding "~" and cleaning. The
// file is rewritten only if a host changed.
func (s *ManualStore) ReplaceIdentity(oldPath, newPath string) error {
	manualMu.Lock()
	defer manualMu.Unlock()
	hosts, err := s.load()
	if err != nil {
		return err
	}
	want := normalizePath(oldPath)
	changed := false
	for i := range hosts {
		if hosts[i].IdentityFile != "" && normalizePath(hosts[i].IdentityFile) == want {
			hosts[i].IdentityFile = newPath
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.store(hosts)
}

func (s *ManualStore) load() ([]ManualHost, error) {
	if s.Path == "" {
		return nil, errors.New("manual host store has no path")
	}
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read manual hosts: %w", err)
	}
	var f manualFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse manual hosts %s: %w", s.Path, err)
	}
	if f.Version > manualFileVersion {
		return nil, fmt.Errorf("manual hosts %s: unsupported version %d", s.Path, f.Version)
	}
	return f.Hosts, nil
}

// store writes hosts atomically: to a temporary file in the same directory,
// synced and then renamed over Path.
func (s *ManualStore) store(hosts []ManualHost) error {
	if hosts == nil {
		hosts = []ManualHost{}
	}
	data, err := json.MarshalIndent(manualFile{Version: manualFileVersion, Hosts: hosts}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode manual hosts: %w", err)
	}
	data = append(data, '\n')

	if err := writeAtomic(s.Path, data); err != nil {
		return fmt.Errorf("write manual hosts: %w", err)
	}
	return nil
}

// writeAtomic writes data to a temporary file in the directory of path,
// syncs it and renames it over path, creating the directory if needed.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	// CreateTemp creates the file with mode 0600; on Windows the inherited
	// ACL of the data directory applies.
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func validate(h ManualHost) error {
	if h.HostName == "" {
		return errors.New("manual host: host name is required")
	}
	for name, v := range map[string]string{
		"host name":     h.HostName,
		"alias":         h.Alias,
		"user":          h.User,
		"proxy jump":    h.ProxyJump,
		"identity file": h.IdentityFile,
	} {
		if strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("manual host: %s must be a single line", name)
		}
	}
	for name, v := range map[string]string{"host name": h.HostName, "alias": h.Alias, "user": h.User} {
		if strings.ContainsAny(v, " \t") {
			return fmt.Errorf("manual host: %s must not contain spaces", name)
		}
	}
	if h.Port < 0 || h.Port > 65535 {
		return fmt.Errorf("manual host: port %d is out of range", h.Port)
	}
	return nil
}

func newID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate manual host ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func normalizePath(p string) string {
	return filepath.Clean(expandHome(p))
}
