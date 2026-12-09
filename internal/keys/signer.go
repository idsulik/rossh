package keys

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"golang.org/x/crypto/ssh"
)

// ErrPassphraseRequired is returned by LoadSigner when the key is encrypted
// and no passphrase was given.
var ErrPassphraseRequired = errors.New("passphrase required")

// ErrWrongPassphrase is returned by LoadSigner when the given passphrase does
// not decrypt the key.
var ErrWrongPassphrase = errors.New("incorrect passphrase")

// ErrPassphraseCancelled is returned by a PassphraseFunc when the user
// dismisses the passphrase prompt instead of answering it.
var ErrPassphraseCancelled = errors.New("cancelled by the user")

// LoadSigner reads the private key at privatePath and returns a signer for it.
// passphrase is used only when the key is encrypted; an empty passphrase for
// an encrypted key yields ErrPassphraseRequired and an incorrect one yields
// ErrWrongPassphrase. Errors never contain the passphrase.
func LoadSigner(privatePath string, passphrase []byte) (ssh.Signer, error) {
	raw, err := LoadPrivateKey(privatePath, passphrase)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		return nil, fmt.Errorf("create signer for %s: %w", privatePath, err)
	}
	return signer, nil
}

// LoadPrivateKey reads and decrypts the private key at privatePath, with the
// same passphrase rules and errors as LoadSigner.
func LoadPrivateKey(privatePath string, passphrase []byte) (any, error) {
	data, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	defer clear(data)

	raw, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		var missing *ssh.PassphraseMissingError
		if !errors.As(err, &missing) {
			return nil, fmt.Errorf("parse private key %s: %w", privatePath, err)
		}
		if len(passphrase) == 0 {
			return nil, fmt.Errorf("%s: %w", privatePath, ErrPassphraseRequired)
		}
		raw, err = ssh.ParseRawPrivateKeyWithPassphrase(data, passphrase)
		if err != nil {
			if errors.Is(err, x509.IncorrectPasswordError) {
				return nil, fmt.Errorf("%s: %w", privatePath, ErrWrongPassphrase)
			}
			return nil, fmt.Errorf("decrypt private key %s: %w", privatePath, err)
		}
	}
	return raw, nil
}
