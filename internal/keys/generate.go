package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	defaultRSABits   = 4096
	minRSABits       = 2048
	defaultECDSABits = 256
)

// Generate creates a new key pair of type t. bits selects the RSA modulus size
// (default 4096, minimum 2048) or the ECDSA curve (256, 384 or 521; default
// 256) and is ignored for ed25519; 0 selects the default. When passphrase is
// non-empty the private key is encrypted with it.
//
// privPEM is the private key in OpenSSH PEM format. authorizedLine is the
// public key in authorized_keys format, followed by comment when it is not
// empty, and terminated by a newline.
func Generate(t KeyType, bits int, comment string, passphrase []byte) (privPEM []byte, authorizedLine []byte, pub ssh.PublicKey, err error) {
	var (
		priv      crypto.PrivateKey
		cryptoPub crypto.PublicKey
	)
	switch t {
	case KeyEd25519:
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		priv, cryptoPub = edPriv, edPub
	case KeyRSA:
		if bits == 0 {
			bits = defaultRSABits
		}
		if bits < minRSABits {
			return nil, nil, nil, fmt.Errorf("rsa key size %d is below the minimum of %d bits", bits, minRSABits)
		}
		rsaPriv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("generate rsa key: %w", err)
		}
		priv, cryptoPub = rsaPriv, &rsaPriv.PublicKey
	case KeyECDSA:
		if bits == 0 {
			bits = defaultECDSABits
		}
		var curve elliptic.Curve
		switch bits {
		case 256:
			curve = elliptic.P256()
		case 384:
			curve = elliptic.P384()
		case 521:
			curve = elliptic.P521()
		default:
			return nil, nil, nil, fmt.Errorf("unsupported ecdsa key size %d (use 256, 384 or 521)", bits)
		}
		ecPriv, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("generate ecdsa key: %w", err)
		}
		priv, cryptoPub = ecPriv, &ecPriv.PublicKey
	default:
		return nil, nil, nil, fmt.Errorf("unsupported key type %q", t)
	}

	var block *pem.Block
	if len(passphrase) > 0 {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, comment, passphrase)
	} else {
		block, err = ssh.MarshalPrivateKey(priv, comment)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode private key: %w", err)
	}

	pub, err = ssh.NewPublicKey(cryptoPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encode public key: %w", err)
	}

	return pem.EncodeToMemory(block), []byte(formatAuthorizedLine(pub, comment) + "\n"), pub, nil
}
