// Package accounts stores the provider accounts configured in rossh (Git
// hosting and cloud providers) as JSON in the data directory
// (<DataDir>/accounts.json).
//
// The file holds what identifies an account: provider, display name, base
// URL, SSH host and, for cloud accounts, the default SSH user and the AWS
// regions to scan. It never holds a token or any other credential; those
// live in the OS secret store (see package secrets) under the account's
// SecretKey.
package accounts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Provider is a Git hosting or cloud provider.
type Provider string

const (
	// GitHub is github.com or a GitHub Enterprise Server.
	GitHub Provider = "github"
	// GitLab is gitlab.com or a self-managed GitLab.
	GitLab Provider = "gitlab"
	// Bitbucket is Bitbucket Cloud (bitbucket.org) only.
	Bitbucket Provider = "bitbucket"

	// Hetzner is a Hetzner Cloud project (api.hetzner.cloud).
	Hetzner Provider = "hetzner"
	// DigitalOcean is a DigitalOcean account (api.digitalocean.com).
	DigitalOcean Provider = "digitalocean"
	// AWS is an AWS account, reached through the EC2 API of each region.
	AWS Provider = "aws"
)

// Providers lists the supported providers in display order.
var Providers = []Provider{GitHub, GitLab, Bitbucket, Hetzner, DigitalOcean, AWS}

// Label returns the provider's display name.
func (p Provider) Label() string {
	switch p {
	case GitHub:
		return "GitHub"
	case GitLab:
		return "GitLab"
	case Bitbucket:
		return "Bitbucket Cloud"
	case Hetzner:
		return "Hetzner Cloud"
	case DigitalOcean:
		return "DigitalOcean"
	case AWS:
		return "AWS"
	}
	return string(p)
}

// IsCloud reports whether p is a cloud provider (Hetzner, DigitalOcean,
// AWS) rather than a Git hosting provider.
func (p Provider) IsCloud() bool {
	return p == Hetzner || p == DigitalOcean || p == AWS
}

// DefaultSSHUser is the login user for discovered VMs of a cloud provider
// when the account does not set one: root on Hetzner and DigitalOcean,
// ec2-user on AWS. It is "" for Git hosting providers.
func (p Provider) DefaultSSHUser() string {
	switch p {
	case Hetzner, DigitalOcean:
		return "root"
	case AWS:
		return "ec2-user"
	}
	return ""
}

// MaxNameLength bounds an account's display name, in characters.
const MaxNameLength = 80

// Account is one provider account. It never holds a token.
type Account struct {
	// ID is assigned by Store.Save.
	ID       string   `json:"id"`
	Provider Provider `json:"provider"`
	// Name is the display name, such as "Work GitHub".
	Name string `json:"name"`
	// BaseURL is the web address of a GitHub Enterprise Server or a
	// self-managed GitLab, such as "https://git.example.com". Empty means
	// the public service. Bitbucket accounts have none.
	BaseURL string `json:"baseUrl"`
	// SSHHost overrides the SSH endpoint used to verify a new key, as
	// "host" or "host:port". Empty means the host of BaseURL (or the
	// public service's SSH host) on port 22.
	SSHHost string `json:"sshHost"`
	// Username is the Atlassian account email that a Bitbucket API token
	// is used with. Other providers do not need it.
	Username string `json:"username"`
	// DefaultUser (cloud accounts) is the SSH login user for the
	// account's discovered VMs. Empty means the provider's default (see
	// Provider.DefaultSSHUser).
	DefaultUser string `json:"defaultUser,omitempty"`
	// Regions (AWS accounts) are the regions to scan, such as
	// "eu-west-1". Empty means every region enabled for the account.
	Regions   []string  `json:"regions,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// SSHUser is the login user for the account's discovered VMs: DefaultUser,
// or the provider's default.
func (a Account) SSHUser() string {
	if a.DefaultUser != "" {
		return a.DefaultUser
	}
	return a.Provider.DefaultSSHUser()
}

// SecretKey is the account's key in the OS secret store.
func (a Account) SecretKey() string {
	return string(a.Provider) + ":" + a.ID
}

// Label is the account's display name, or the provider's when it has none.
func (a Account) Label() string {
	if a.Name != "" {
		return a.Name
	}
	return a.Provider.Label()
}

var idRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

// ErrTokenRequired is returned when an edit changes where, or as whom, an
// account's token would be sent, and no new token was given: a stored
// token is only ever sent to the address it was entered for.
var ErrTokenRequired = errors.New("the base URL or the account email changed; enter the token again, since rossh only sends a token to the address it was entered for")

// TokenTargetChanged reports whether account b would send its token to a
// different place, or as a different user, than account a: another
// provider, another base URL (API origin) or, for Bitbucket, another
// account email. Both accounts must be normalized. The SSH host, the
// default SSH user and the AWS regions do not count: the regions are all
// endpoints of the same AWS account, which the access key belongs to. (An
// AWS access key ID is kept in the secret store with its secret, so
// changing it always means entering new credentials.)
func TokenTargetChanged(a, b Account) bool {
	return a.Provider != b.Provider || a.BaseURL != b.BaseURL || a.Username != b.Username
}

// MaxRegions bounds the AWS regions an account lists.
const MaxRegions = 40

var (
	// regionRe matches an AWS region name, such as "eu-west-1" or
	// "us-gov-west-1". It is strict because a region becomes part of an
	// API host name.
	regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$`)
	// userRe matches an SSH login user name.
	userRe = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$`)
)

// ValidRegion reports whether s is a well-formed AWS region name.
func ValidRegion(s string) bool {
	return regionRe.MatchString(s)
}

// Normalize trims every field and checks it. ID and CreatedAt are not
// checked here; Store.Save sets them.
func Normalize(a Account) (Account, error) {
	a.Provider = Provider(strings.ToLower(strings.TrimSpace(string(a.Provider))))
	if !slices.Contains(Providers, a.Provider) {
		return a, fmt.Errorf("unsupported provider %q", a.Provider)
	}
	a.Name = strings.TrimSpace(a.Name)
	if utf8.RuneCountInString(a.Name) > MaxNameLength {
		return a, fmt.Errorf("the name is longer than %d characters", MaxNameLength)
	}
	if strings.ContainsAny(a.Name, "\r\n\x00") {
		return a, errors.New("the name must be a single line")
	}

	base, err := normalizeBaseURL(a.BaseURL)
	if err != nil {
		return a, err
	}
	if base != "" && a.Provider == Bitbucket {
		return a, errors.New("Bitbucket accounts use Bitbucket Cloud and take no base URL")
	}
	a.BaseURL = base

	a.SSHHost = strings.TrimSpace(a.SSHHost)
	if a.SSHHost != "" {
		if _, _, err := SplitHostPort(a.SSHHost); err != nil {
			return a, err
		}
	}

	if a.Provider.IsCloud() {
		return normalizeCloud(a)
	}
	a.DefaultUser = ""
	a.Regions = nil

	a.Username = strings.TrimSpace(a.Username)
	if a.Provider == Bitbucket {
		if a.Username == "" {
			return a, errors.New("enter the email address of your Atlassian account; Bitbucket API tokens are used with it")
		}
		if strings.ContainsAny(a.Username, " \t\r\n:\x00") {
			return a, errors.New("the email address must not contain spaces or colons")
		}
	} else {
		a.Username = ""
	}
	return a, nil
}

// normalizeCloud checks the fields of a cloud account. The API address of
// a cloud provider is fixed, so it takes no base URL, SSH host or user
// name.
func normalizeCloud(a Account) (Account, error) {
	if a.BaseURL != "" {
		return a, fmt.Errorf("%s accounts use the provider's public API and take no base URL", a.Provider.Label())
	}
	if a.SSHHost != "" {
		return a, fmt.Errorf("%s accounts take no SSH host", a.Provider.Label())
	}
	a.Username = ""
	a.DefaultUser = strings.TrimSpace(a.DefaultUser)
	if a.DefaultUser != "" && !userRe.MatchString(a.DefaultUser) {
		return a, fmt.Errorf("the default SSH user %q is not a valid user name", a.DefaultUser)
	}
	if a.Provider != AWS {
		a.Regions = nil
		return a, nil
	}
	var regions []string
	for _, r := range a.Regions {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		if !ValidRegion(r) {
			return a, fmt.Errorf("%q is not an AWS region name, such as eu-west-1", r)
		}
		if !slices.Contains(regions, r) {
			regions = append(regions, r)
		}
	}
	if len(regions) > MaxRegions {
		return a, fmt.Errorf("list at most %d regions", MaxRegions)
	}
	slices.Sort(regions)
	a.Regions = regions
	return a, nil
}

// NormalizeBaseURL checks and normalizes a provider base URL as Normalize
// does: https, a host, no user information, query or fragment, no trailing
// slash. Empty stays empty (the public service).
func NormalizeBaseURL(raw string) (string, error) {
	return normalizeBaseURL(raw)
}

// normalizeBaseURL checks a provider base URL: https, a host, no user
// information, query or fragment. The trailing slash is dropped.
func normalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the base URL %q is not a valid address, such as https://git.example.com", raw)
	}
	if u.Scheme != "https" {
		return "", errors.New("the base URL must start with https://; rossh never sends a token over an unencrypted connection")
	}
	if u.User != nil {
		return "", errors.New("the base URL must not contain a user name or password")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("the base URL must not contain a query or fragment")
	}
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// SplitHostPort parses an SSH host override, "host" or "host:port" (IPv6
// in brackets). port is 0 when not given.
func SplitHostPort(s string) (host string, port int, err error) {
	bad := fmt.Errorf("the SSH host %q must be a host name with an optional port, such as git.example.com:2222", s)
	if s == "" || strings.ContainsAny(s, " \t\r\n/@\x00") {
		return "", 0, bad
	}
	host = s
	if strings.HasPrefix(s, "[") || strings.Count(s, ":") == 1 {
		h, p, err := net.SplitHostPort(s)
		if err != nil {
			if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
				return s[1 : len(s)-1], 0, nil
			}
			return "", 0, bad
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, bad
		}
		host, port = h, n
	}
	if host == "" {
		return "", 0, bad
	}
	return strings.ToLower(host), port, nil
}

// Store keeps accounts in a JSON file at Path. A missing file holds no
// accounts.
type Store struct {
	Path string
}

type file struct {
	Version  int       `json:"version"`
	Accounts []Account `json:"accounts"`
}

const fileVersion = 1

var mu sync.Mutex

// ErrNotFound is returned for an account ID that is not stored.
var ErrNotFound = errors.New("account not found")

func (s *Store) load() ([]Account, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read accounts: %w", err)
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("read accounts %s: %w", s.Path, err)
	}
	return f.Accounts, nil
}

func (s *Store) save(list []Account) error {
	if list == nil {
		list = []Account{}
	}
	data, err := json.MarshalIndent(file{Version: fileVersion, Accounts: list}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(s.Path, append(data, '\n')); err != nil {
		return fmt.Errorf("write accounts: %w", err)
	}
	return nil
}

// List returns every account in the order they were added.
func (s *Store) List() ([]Account, error) {
	mu.Lock()
	defer mu.Unlock()
	return s.load()
}

// Get returns the account with the given ID, or ErrNotFound.
func (s *Store) Get(id string) (Account, error) {
	list, err := s.List()
	if err != nil {
		return Account{}, err
	}
	for _, a := range list {
		if a.ID == id {
			return a, nil
		}
	}
	return Account{}, fmt.Errorf("%w: %s", ErrNotFound, id)
}

// Save adds a (when its ID is empty) or replaces the stored account with the
// same ID, and returns it as stored. The provider of an existing account
// cannot change, since its token is stored under the provider's name.
func (s *Store) Save(a Account, now time.Time) (Account, error) {
	a, err := Normalize(a)
	if err != nil {
		return a, err
	}
	mu.Lock()
	defer mu.Unlock()
	list, err := s.load()
	if err != nil {
		return a, err
	}
	if a.ID == "" {
		if a.ID, err = newID(); err != nil {
			return a, err
		}
		a.CreatedAt = now.UTC().Truncate(time.Second)
		list = append(list, a)
	} else {
		if !idRe.MatchString(a.ID) {
			return a, fmt.Errorf("invalid account ID %q", a.ID)
		}
		i := slices.IndexFunc(list, func(x Account) bool { return x.ID == a.ID })
		if i < 0 {
			return a, fmt.Errorf("%w: %s", ErrNotFound, a.ID)
		}
		if list[i].Provider != a.Provider {
			return a, errors.New("the provider of an account cannot be changed; add a new account instead")
		}
		a.CreatedAt = list[i].CreatedAt
		list[i] = a
	}
	if err := s.save(list); err != nil {
		return a, err
	}
	return a, nil
}

// Delete removes the account with the given ID. A missing account is not
// an error.
func (s *Store) Delete(id string) error {
	mu.Lock()
	defer mu.Unlock()
	list, err := s.load()
	if err != nil {
		return err
	}
	out := slices.DeleteFunc(list, func(a Account) bool { return a.ID == id })
	return s.save(out)
}

func newID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate account ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// writeAtomic writes data to a temporary file next to path (mode 0600),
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
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}
