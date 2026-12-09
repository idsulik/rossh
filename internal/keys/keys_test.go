package keys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestLoadSignerEncryptedKeyRequiresCorrectPassphrase(t *testing.T) {
	priv, _, pub, err := Generate(KeyEd25519, 0, "c", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := LoadSigner(path, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("no passphrase: got %v, want ErrPassphraseRequired", err)
	}

	if _, err := LoadSigner(path, []byte("wrong")); err == nil {
		t.Fatal("wrong passphrase: expected an error")
	} else if !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got %v, want ErrWrongPassphrase", err)
	}

	s, err := LoadSigner(path, []byte("pw"))
	if err != nil {
		t.Fatalf("correct passphrase: %v", err)
	}
	if got, want := ssh.FingerprintSHA256(s.PublicKey()), ssh.FingerprintSHA256(pub); got != want {
		t.Fatalf("fingerprint %s, want %s", got, want)
	}
}

func TestKeyringPrivateKeyAsksForPassphrase(t *testing.T) {
	priv, _, pub, err := Generate(KeyEd25519, 0, "c", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	var asked []int
	kr := NewKeyring(func(_ context.Context, p string, attempt int) ([]byte, error) {
		asked = append(asked, attempt)
		if attempt == 1 {
			return []byte("wrong"), nil
		}
		return []byte("pw"), nil
	})
	raw, err := kr.PrivateKey(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := ssh.FingerprintSHA256(s.PublicKey()), ssh.FingerprintSHA256(pub); got != want {
		t.Fatalf("fingerprint %s, want %s", got, want)
	}
	if len(asked) != 2 {
		t.Fatalf("asked %v times, want 2", asked)
	}

	// Without a way to ask, an encrypted key is refused.
	if _, err := NewKeyring(nil).PrivateKey(context.Background(), path); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("got %v, want ErrPassphraseRequired", err)
	}
}
