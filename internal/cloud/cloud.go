// Package cloud talks to cloud providers (Hetzner Cloud, DigitalOcean, AWS
// EC2) for two things only: listing the account's running VMs, so they can
// be added to the inventory, and replacing an old public key with a new
// one in the account's SSH key list after a rotation (see Replace), so that
// VMs created later get the new key.
//
// It never touches a running VM through the API: no SSM, no rescue mode,
// no metadata or user-data rewrite. Running VMs are rotated over SSH like
// any other host.
//
// Credentials are only those entered in rossh. rossh never reads local
// cloud credentials: no ~/.aws files, no AWS_* environment variables, no
// hcloud or doctl configuration. Requests go only to the provider's fixed
// API address over https, redirects are refused and response bodies are
// capped. A credential never appears in an error message.
package cloud

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
)

// VM is a running virtual machine of a cloud account.
type VM struct {
	// ID is the provider's ID of the VM (an AWS instance ID, a Hetzner or
	// DigitalOcean server ID).
	ID   string `json:"id"`
	Name string `json:"name"`
	// Region is the AWS region, Hetzner location or DigitalOcean region.
	Region string `json:"region"`
	IPv4   string `json:"ipv4"`
	IPv6   string `json:"ipv6"`
}

// Address is the VM's public IPv4 address, or its IPv6 address when it
// has no public IPv4.
func (v VM) Address() string {
	if v.IPv4 != "" {
		return v.IPv4
	}
	return v.IPv6
}

// Key is an SSH public key in a cloud account's key list (an AWS key pair
// in one region).
type Key struct {
	// ID is the provider's key ID (an AWS key pair ID), used to delete it.
	ID   string `json:"id"`
	Name string `json:"name"`
	// Region is the AWS region of a key pair; "" for providers whose key
	// list covers the whole account.
	Region string `json:"region"`
	// PublicKey is the key in authorized_keys form, "<type> <base64>".
	PublicKey string `json:"publicKey"`
	// Fingerprint is the SHA256 fingerprint, or "" if the key could not be
	// parsed.
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"createdAt"`
}

// Provider is the API of one cloud account, authenticated with the
// credentials entered in rossh.
type Provider interface {
	// Check verifies the credentials with a read-only call and returns a
	// short description of what they reach, such as "3 SSH keys".
	Check(ctx context.Context) (string, error)
	// ListVMs returns the account's running VMs. When some regions could
	// not be listed, it returns the VMs of the others and a *RegionError.
	ListVMs(ctx context.Context) ([]VM, error)
	// ListKeys returns the account's SSH keys (for AWS, the key pairs of
	// every scanned region). When some regions could not be listed, it
	// returns the keys of the others and a *RegionError.
	ListKeys(ctx context.Context) ([]Key, error)
	// ImportKey adds publicKey (authorized_keys form) under name; region
	// is the AWS region and "" for other providers.
	ImportKey(ctx context.Context, region, name, publicKey string) (Key, error)
	// DeleteKey deletes k from the key list.
	DeleteKey(ctx context.Context, k Key) error
}

// Credentials are what rossh sends to a cloud provider. Hetzner and
// DigitalOcean use Token; AWS uses an access key.
type Credentials struct {
	Token           string
	AccessKeyID     string
	SecretAccessKey string
}

// Secrets returns the credential strings, for secrets.Redact.
func (c Credentials) Secrets() []string {
	return []string{c.Token, c.AccessKeyID, c.SecretAccessKey}
}

var accessKeyIDRe = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

// EncodeCredentials turns credentials into the single string that is kept
// in the OS secret store: the token, or "<access key id>:<secret>" for AWS.
func EncodeCredentials(p accounts.Provider, c Credentials) (string, error) {
	if p == accounts.AWS {
		id, sec := strings.TrimSpace(c.AccessKeyID), strings.TrimSpace(c.SecretAccessKey)
		if id == "" || sec == "" {
			return "", errors.New("enter both the access key ID and the secret access key")
		}
		if !accessKeyIDRe.MatchString(id) {
			return "", errors.New("the access key ID looks wrong; it is a string of capital letters and digits, such as AKIA…")
		}
		if strings.ContainsFunc(sec, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return "", errors.New("the secret access key must not contain spaces or line breaks")
		}
		return id + ":" + sec, nil
	}
	t := strings.TrimSpace(c.Token)
	if t == "" {
		return "", errors.New("enter the API token")
	}
	return t, nil
}

// DecodeCredentials reverses EncodeCredentials.
func DecodeCredentials(p accounts.Provider, s string) (Credentials, error) {
	if p == accounts.AWS {
		id, sec, ok := strings.Cut(s, ":")
		if !ok || id == "" || sec == "" {
			return Credentials{}, errors.New("the stored AWS access key is incomplete; enter it again in Settings › Accounts")
		}
		return Credentials{AccessKeyID: id, SecretAccessKey: sec}, nil
	}
	if s == "" {
		return Credentials{}, errors.New("no token")
	}
	return Credentials{Token: s}, nil
}

// DefaultTimeout bounds each HTTP request.
const DefaultTimeout = 30 * time.Second

// New returns the Provider for cloud account a. client may be nil for a
// default client; it is copied and never follows redirects.
func New(a accounts.Account, c Credentials, client *http.Client) (Provider, error) {
	a, err := accounts.Normalize(a)
	if err != nil {
		return nil, err
	}
	switch a.Provider {
	case accounts.Hetzner:
		if c.Token == "" {
			return nil, errors.New("no token")
		}
		return newHetzner(hetznerAPI, c.Token, client)
	case accounts.DigitalOcean:
		if c.Token == "" {
			return nil, errors.New("no token")
		}
		return newDigitalOcean(digitalOceanAPI, c.Token, client)
	case accounts.AWS:
		if c.AccessKeyID == "" || c.SecretAccessKey == "" {
			return nil, errors.New("no access key")
		}
		return newAWS(c.AccessKeyID, c.SecretAccessKey, a.Regions, client), nil
	}
	return nil, fmt.Errorf("%s is not a cloud provider", a.Provider.Label())
}

// RegionError reports the regions that could not be listed while others
// could.
type RegionError struct {
	// Failed maps each region that failed to its error message.
	Failed map[string]string
}

func (e *RegionError) Error() string {
	var parts []string
	for _, r := range sortedKeys(e.Failed) {
		parts = append(parts, r+": "+e.Failed[r])
	}
	return "some regions could not be listed: " + strings.Join(parts, "; ")
}

// Regions returns the failed regions in order.
func (e *RegionError) Regions() []string { return sortedKeys(e.Failed) }

// APIError is an error response from a provider.
type APIError struct {
	Provider accounts.Provider
	Status   int
	// Code is the provider's error code, if it gave one.
	Code string
	// Message is the provider's explanation, with any credential removed.
	Message string
	// RateLimited is set when the provider refused because of its rate
	// limit.
	RateLimited bool
	RetryAfter  time.Duration
}

func (e *APIError) Error() string {
	label := e.Provider.Label()
	if e.RateLimited {
		if e.RetryAfter > 0 {
			return fmt.Sprintf("%s rate limit reached; try again in %s", label, e.RetryAfter.Round(time.Second))
		}
		return label + " rate limit reached; try again later"
	}
	var hint string
	switch e.Status {
	case http.StatusUnauthorized:
		hint = "the token was rejected; it may be wrong, expired or revoked"
	case http.StatusForbidden:
		hint = "the token may lack a permission rossh needs; see Settings › Accounts"
	}
	msg := fmt.Sprintf("%s answered %d %s", label, e.Status, http.StatusText(e.Status))
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if hint != "" {
		msg += " (" + hint + ")"
	}
	return msg
}

// IsNotFound reports whether err says the thing asked for does not exist.
func IsNotFound(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Status == http.StatusNotFound
	}
	var ne *notFoundError
	return errors.As(err, &ne)
}

type notFoundError struct{ msg string }

func (e *notFoundError) Error() string { return e.msg }

// parsePublicKey normalizes an authorized_keys-form key and returns its
// SHA256 fingerprint. A key that does not parse is returned trimmed with
// an empty fingerprint.
func parsePublicKey(s string) (normalized, fingerprint string) {
	s = strings.TrimSpace(s)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return s, ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return s
}
