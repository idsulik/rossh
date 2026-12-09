// Package keys discovers, generates and loads the user's local SSH keys.
package keys

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// KeyType identifies the algorithm family of an SSH key.
type KeyType string

const (
	KeyEd25519     KeyType = "ed25519"
	KeyRSA         KeyType = "rsa"
	KeyECDSA       KeyType = "ecdsa"
	KeyUnsupported KeyType = "unsupported"
)

// LocalKey describes a private key found in the user's SSH directory.
type LocalKey struct {
	PrivatePath    string        `json:"privatePath"`
	PublicPath     string        `json:"publicPath"`
	Type           KeyType       `json:"type"`
	Bits           int           `json:"bits"`
	Fingerprint    string        `json:"fingerprint"` // "SHA256:..."
	Comment        string        `json:"comment"`
	ModTime        time.Time     `json:"modTime"` // of private key file = key age
	Encrypted      bool          `json:"encrypted"`
	Hardware       bool          `json:"hardware"` // sk-* keys: listed, not rotatable
	AuthorizedLine string        `json:"authorizedLine"`
	PublicKey      ssh.PublicKey `json:"-"`
}

// maxPrivateKeySize bounds how much of a candidate file Scan reads. Real
// private keys are a few kilobytes at most.
const maxPrivateKeySize = 1 << 20

// privateKeyHeaders are the first lines that mark a file as a private key.
var privateKeyHeaders = []string{
	"-----BEGIN OPENSSH PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
}

// Scan lists the private keys in sshDir. A regular file is treated as a
// private key when its first line is a supported PEM header; its public half
// is read from "<name>.pub" when present and otherwise derived from the
// private key where possible. A missing sshDir yields an empty list.
func Scan(sshDir string) ([]LocalKey, error) {
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read ssh directory: %w", err)
	}

	var keys []LocalKey
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".pub") {
			continue
		}
		path := filepath.Join(sshDir, name)
		info, err := os.Stat(path) // follows symlinks
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxPrivateKeySize {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil || !hasPrivateKeyHeader(data) {
			continue
		}
		keys = append(keys, describe(path, info.ModTime(), data))
	}

	sort.Slice(keys, func(i, j int) bool { return keys[i].PrivatePath < keys[j].PrivatePath })
	return keys, nil
}

// hasPrivateKeyHeader reports whether the first line of data is one of
// privateKeyHeaders.
func hasPrivateKeyHeader(data []byte) bool {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	first := strings.TrimSpace(string(line))
	for _, h := range privateKeyHeaders {
		if first == h {
			return true
		}
	}
	return false
}

// describe builds a LocalKey for the private key at path with contents data.
func describe(path string, modTime time.Time, data []byte) LocalKey {
	k := LocalKey{PrivatePath: path, ModTime: modTime, Type: KeyUnsupported}

	var derived ssh.PublicKey
	if raw, err := ssh.ParseRawPrivateKey(data); err == nil {
		if signer, err := ssh.NewSignerFromKey(raw); err == nil {
			derived = signer.PublicKey()
		}
	} else {
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			k.Encrypted = true
			derived = missing.PublicKey // set for OpenSSH-format keys, nil for legacy PEM
		}
	}

	pubPath := path + ".pub"
	if pub, comment, ok := readPublicKey(pubPath); ok {
		k.PublicPath = pubPath
		k.PublicKey = pub
		k.Comment = comment
	} else {
		k.PublicKey = derived
	}

	if k.PublicKey != nil {
		k.Type, k.Bits, k.Hardware = classify(k.PublicKey)
		k.Fingerprint = ssh.FingerprintSHA256(k.PublicKey)
		k.AuthorizedLine = formatAuthorizedLine(k.PublicKey, k.Comment)
	}
	return k
}

// readPublicKey parses the first authorized_keys-style line of the file at
// path.
func readPublicKey(path string) (ssh.PublicKey, string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil {
			return nil, "", false
		}
		return pub, comment, true
	}
	return nil, "", false
}

// Classify returns the key family, size in bits and whether pub is a
// hardware-backed (FIDO/U2F "sk-") key.
func Classify(pub ssh.PublicKey) (KeyType, int, bool) {
	return classify(pub)
}

// classify returns the key family, size in bits and whether pub is a
// hardware-backed (FIDO/U2F "sk-") key.
func classify(pub ssh.PublicKey) (KeyType, int, bool) {
	algo := pub.Type()
	hardware := strings.HasPrefix(algo, "sk-")

	var t KeyType
	switch {
	case algo == ssh.KeyAlgoED25519 || algo == ssh.KeyAlgoSKED25519:
		t = KeyEd25519
	case algo == ssh.KeyAlgoRSA:
		t = KeyRSA
	case strings.HasPrefix(algo, "ecdsa-sha2-") || algo == ssh.KeyAlgoSKECDSA256:
		t = KeyECDSA
	default:
		return KeyUnsupported, 0, hardware
	}

	bits := 0
	if cpk, ok := pub.(ssh.CryptoPublicKey); ok {
		switch key := cpk.CryptoPublicKey().(type) {
		case ed25519.PublicKey:
			bits = 256
		case *rsa.PublicKey:
			bits = key.N.BitLen()
		case *ecdsa.PublicKey:
			bits = key.Curve.Params().BitSize
		}
	}
	return t, bits, hardware
}

// formatAuthorizedLine renders pub as a single authorized_keys line without a
// trailing newline, followed by comment when it is not empty.
func formatAuthorizedLine(pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment = strings.TrimSpace(comment); comment != "" {
		line += " " + comment
	}
	return line
}
