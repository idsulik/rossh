package rotation

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
)

// Limits on what a grant accepts.
const (
	// MaxGrantInput is the most text ParseGrantKeys reads.
	MaxGrantInput = 256 << 10
	// MaxGrantKeys is the most keys one grant may add.
	MaxGrantKeys = 50
	// MaxGrantCommentLength is the longest comment of a granted line, in
	// characters.
	MaxGrantCommentLength = 200
	// MaxGrantFromLength is the longest from= pattern list.
	MaxGrantFromLength = 1024
	// MinGrantRSABits is the smallest RSA key a grant accepts.
	MinGrantRSABits = 2048
)

// Sources of the keys of a grant (GrantRecord.Source).
const (
	GrantSourcePaste  = "paste"
	GrantSourceFile   = "file"
	GrantSourceGitHub = "github"
)

// ErrPrivateKey is returned when the text given as a public key is, or
// contains, a private key. The text is never kept, logged or quoted.
var ErrPrivateKey = errors.New("this is a private key, which must never be shared; give the public key instead (the .pub file, or the line starting with ssh-ed25519, ssh-rsa or ecdsa-sha2-). rossh did not keep it")

// GrantKey is a public key offered for a grant, as parsed from pasted text,
// a .pub file or a GitHub user's key list.
type GrantKey struct {
	// Type is the key family as in probe.KeyEntry ("ed25519", "rsa",
	// "ecdsa", "sk-ed25519", ...).
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Fingerprint string `json:"fingerprint"`
	// Comment is the key's comment, or the default comment if it has none.
	Comment string `json:"comment"`
	// PublicKey is "<algorithm> <base64>", without options or comment.
	PublicKey string `json:"publicKey"`
	// Problem is why the key cannot be granted, or "".
	Problem string `json:"problem"`
}

// ParseGrantKeys reads public keys in authorized_keys format from text, one
// per line; blank lines and lines starting with '#' are ignored. A key
// without a comment gets defaultComment. Keys that are well formed but may
// not be granted (DSA, RSA under MinGrantRSABits, certificates, unknown
// types) are returned with Problem set. Text holding a private key fails
// with ErrPrivateKey, and other errors never quote the text either.
// Duplicate keys are listed once.
func ParseGrantKeys(text, defaultComment string) ([]GrantKey, error) {
	if looksPrivate(text) {
		return nil, ErrPrivateKey
	}
	if len(text) > MaxGrantInput {
		return nil, fmt.Errorf("the text is longer than %d KiB; give only the public keys", MaxGrantInput>>10)
	}
	var out []GrantKey
	seen := map[string]bool{}
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "----") {
			return nil, fmt.Errorf("line %d: keys in the SSH2 (RFC 4716) format are not supported; convert the key with ssh-keygen -i -f FILE first", n+1)
		}
		var k GrantKey
		var comment string
		if dk, c, ok := parseDSALine(line); ok {
			// x/crypto/ssh no longer parses DSA keys; recognise them to
			// say why they are refused.
			k, comment = dk, c
		} else {
			pub, c, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
			if err != nil {
				return nil, fmt.Errorf("line %d is not an OpenSSH public key", n+1)
			}
			if len(options) > 0 {
				return nil, fmt.Errorf("line %d has authorized_keys options; give the key without them and set the restrictions in rossh", n+1)
			}
			k, comment = describeGrantKey(pub), c
		}
		if seen[k.Fingerprint] {
			continue
		}
		seen[k.Fingerprint] = true
		k.Comment = cleanComment(comment)
		if k.Comment == "" {
			k.Comment = cleanComment(defaultComment)
		}
		out = append(out, k)
		if len(out) > MaxGrantKeys {
			return nil, fmt.Errorf("more than %d keys; grant them in smaller groups", MaxGrantKeys)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no public key found; give a line such as \"ssh-ed25519 AAAA... user@laptop\"")
	}
	return out, nil
}

// looksPrivate reports whether text holds a private key in any of the
// usual formats (OpenSSH, PEM, PKCS#8, PuTTY).
func looksPrivate(text string) bool {
	return strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, "PuTTY-User-Key-File")
}

// describeGrantKey describes pub and says why it may not be granted.
func describeGrantKey(pub ssh.PublicKey) GrantKey {
	t, bits, _ := keys.Classify(pub)
	k := GrantKey{
		Type:        probe.KeyTypeName(pub),
		Bits:        bits,
		Fingerprint: ssh.FingerprintSHA256(pub),
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
	}
	switch {
	case isCertificate(pub):
		k.Problem = "certificates cannot be granted; give the plain public key"
	case pub.Type() == ssh.KeyAlgoDSA:
		k.Problem = "DSA keys are not accepted: they are weak and current OpenSSH no longer accepts them"
	case t == keys.KeyRSA && bits < MinGrantRSABits:
		k.Problem = fmt.Sprintf("RSA keys shorter than %d bits are not accepted (this one has %d bits)", MinGrantRSABits, bits)
	case t == keys.KeyUnsupported:
		k.Problem = fmt.Sprintf("keys of type %s are not accepted", pub.Type())
	}
	return k
}

// parseDSALine recognises "ssh-dss <base64>[ comment]", a DSA public key,
// and describes it with its Problem set.
func parseDSALine(line string) (GrantKey, string, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "ssh-dss" {
		return GrantKey{}, "", false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return GrantKey{}, "", false
	}
	var w struct {
		Name       string
		P, Q, G, Y *big.Int
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &w); err != nil || w.Name != "ssh-dss" || w.P == nil {
		return GrantKey{}, "", false
	}
	sum := sha256.Sum256(blob)
	comment := strings.TrimSpace(strings.Join(fields[2:], " "))
	return GrantKey{
		Type:        "dsa",
		Bits:        w.P.BitLen(),
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
		PublicKey:   "ssh-dss " + fields[1],
		Problem:     "DSA keys are not accepted: they are weak and current OpenSSH no longer accepts them",
	}, comment, true
}

func isCertificate(pub ssh.PublicKey) bool {
	_, ok := pub.(*ssh.Certificate)
	return ok
}

// cleanComment trims a comment and drops control characters, so it stays
// on one line.
func cleanComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// ValidateGrantComment checks a comment for a granted line: one line,
// printable, at most MaxGrantCommentLength characters.
func ValidateGrantComment(c string) error {
	if strings.IndexFunc(c, unicode.IsControl) >= 0 {
		return errors.New("the comment must be a single line of printable text")
	}
	if utf8.RuneCountInString(c) > MaxGrantCommentLength {
		return fmt.Errorf("the comment is longer than %d characters", MaxGrantCommentLength)
	}
	return nil
}

// fromPatternRe is one element of a from= pattern list: a host name or
// address pattern with OpenSSH wildcards (* and ?), an optional negation
// (!) and an optional CIDR suffix.
var fromPatternRe = regexp.MustCompile(`^!?[A-Za-z0-9.:*?/_%-]+$`)

// ValidateGrantFrom checks a from= pattern list: comma-separated host or
// address patterns, without quotes, whitespace or newlines.
func ValidateGrantFrom(from string) error {
	switch {
	case from == "":
		return errors.New("the source restriction is empty")
	case strings.ContainsAny(from, `"'\`):
		return errors.New("the source restriction must not contain quotes or backslashes")
	case strings.IndexFunc(from, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
		return errors.New("the source restriction must not contain spaces or line breaks; separate patterns with commas")
	case len(from) > MaxGrantFromLength:
		return fmt.Errorf("the source restriction is longer than %d characters", MaxGrantFromLength)
	}
	for _, p := range strings.Split(from, ",") {
		if p == "" {
			return errors.New("the source restriction has an empty pattern; remove the extra comma")
		}
		if !fromPatternRe.MatchString(p) {
			return fmt.Errorf("%q is not a host or address pattern (letters, digits, '.', ':', '-', '*', '?', '/' and a leading '!' only)", p)
		}
	}
	return nil
}

// ParseGrantExpiry parses an expiry date (YYYY-MM-DD). It must be after
// the day of now (in now's location): the key stops working at the start
// of that day, in the server's time zone.
func ParseGrantExpiry(s string, now time.Time) (time.Time, error) {
	d, err := time.ParseInLocation(time.DateOnly, s, now.Location())
	if err != nil {
		return time.Time{}, fmt.Errorf("the expiry date %q is not a date in the form YYYY-MM-DD", s)
	}
	y, m, day := now.Date()
	today := time.Date(y, m, day, 0, 0, 0, 0, now.Location())
	if !d.After(today) {
		return time.Time{}, errors.New("the expiry date must be in the future")
	}
	if d.Year() > 9999 {
		return time.Time{}, errors.New("the expiry date is too far in the future")
	}
	return d, nil
}

// GrantOptions renders the options of a granted line: from="LIST" and
// expiry-time="YYYYMMDD", in that order, or "" if neither is set. from
// must have passed ValidateGrantFrom.
func GrantOptions(from string, expires time.Time) string {
	var opts []string
	if from != "" {
		opts = append(opts, `from="`+from+`"`)
	}
	if !expires.IsZero() {
		opts = append(opts, `expiry-time="`+expires.Format("20060102")+`"`)
	}
	return strings.Join(opts, ",")
}

// opensshVersionRe matches the software version of an OpenSSH server
// (including OpenSSH for Windows) in its SSH version string.
var opensshVersionRe = regexp.MustCompile(`^SSH-2\.0-OpenSSH_(?:for_Windows_)?(\d+)\.(\d+)`)

// OpenSSHVersion returns the OpenSSH version a server reports in its SSH
// version string, such as "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3". ok is false for
// another implementation or an unknown string.
func OpenSSHVersion(serverVersion string) (major, minor int, ok bool) {
	m := opensshVersionRe.FindStringSubmatch(serverVersion)
	if m == nil {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// SupportsExpiryTime reports whether a server with this SSH version string
// is known to honour expiry-time in authorized_keys: OpenSSH 8.2 or later.
// Anything else, including an unknown string, does not count, so a key
// meant to expire is never added where it might never expire.
func SupportsExpiryTime(serverVersion string) bool {
	major, minor, ok := OpenSSHVersion(serverVersion)
	return ok && (major > 8 || (major == 8 && minor >= 2))
}

// GrantRequest asks for a new grant job: the keys are added to the
// authorized_keys of the hosts, with the same options on every line.
type GrantRequest struct {
	Keys    []GrantKeyInput `json:"keys"`
	HostIDs []string        `json:"hostIds"`
	// Expires is the date the keys stop working (YYYY-MM-DD), or "" for
	// no expiry.
	Expires string `json:"expires"`
	// From is a from= pattern list restricting where the keys may log in
	// from, or "".
	From string `json:"from"`
	// Label says why access is granted (for whom, a ticket). It is kept
	// in the job only and never written to a server.
	Label string `json:"label"`
	// Source is one of the GrantSource* values; GitHubLogin names the user
	// the keys were imported from.
	Source      string `json:"source"`
	GitHubLogin string `json:"githubLogin"`
}

// GrantKeyInput is one key of a GrantRequest.
type GrantKeyInput struct {
	// PublicKey is the key in authorized_keys format; anything after the
	// key data is ignored in favour of Comment.
	PublicKey string `json:"publicKey"`
	// Comment is written at the end of the key's line.
	Comment string `json:"comment"`
}

// GrantRecord describes a grant job's keys and options. It holds public
// keys only.
type GrantRecord struct {
	Keys []GrantedKey `json:"keys"`
	// Options is the exact options text of every added line, or "".
	Options string `json:"options"`
	// Expires (YYYY-MM-DD) and From are the restrictions in Options.
	Expires string `json:"expires,omitempty"`
	From    string `json:"from,omitempty"`
	// Label says why access was granted; it never leaves this machine.
	Label       string `json:"label"`
	Source      string `json:"source"`
	GitHubLogin string `json:"githubLogin,omitempty"`
}

// GrantedKey is one key of a grant and the exact line added for it.
type GrantedKey struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Comment     string `json:"comment"`
	// Line is the exact authorized_keys line rossh adds:
	// "[options ]<algorithm> <base64>[ comment]".
	Line string `json:"line"`
}

// Clone returns a deep copy of g.
func (g *GrantRecord) Clone() *GrantRecord {
	if g == nil {
		return nil
	}
	c := *g
	c.Keys = append([]GrantedKey(nil), g.Keys...)
	return &c
}

// NewGrantRecord checks req's keys and options at time now and returns the
// record of the lines a grant adds. Hosts are not looked at.
func NewGrantRecord(req GrantRequest, now time.Time) (*GrantRecord, error) {
	if len(req.Keys) == 0 {
		return nil, errors.New("no key selected")
	}
	if len(req.Keys) > MaxGrantKeys {
		return nil, fmt.Errorf("more than %d keys; grant them in smaller groups", MaxGrantKeys)
	}
	rec := &GrantRecord{Source: req.Source}
	switch req.Source {
	case GrantSourcePaste, GrantSourceFile:
	case GrantSourceGitHub:
		login := strings.TrimSpace(req.GitHubLogin)
		if !gitprov.ValidGitHubLogin(login) {
			return nil, errors.New("not a valid GitHub login")
		}
		rec.GitHubLogin = login
	case "":
		rec.Source = GrantSourcePaste
	default:
		return nil, fmt.Errorf("unknown key source %q", req.Source)
	}

	var expires time.Time
	if s := strings.TrimSpace(req.Expires); s != "" {
		d, err := ParseGrantExpiry(s, now)
		if err != nil {
			return nil, err
		}
		expires, rec.Expires = d, d.Format(time.DateOnly)
	}
	if req.From != "" {
		if err := ValidateGrantFrom(req.From); err != nil {
			return nil, err
		}
		rec.From = req.From
	}
	rec.Options = GrantOptions(rec.From, expires)
	rec.Label, _ = NormalizeReason(req.Label, "")
	if utf8.RuneCountInString(rec.Label) > MaxReasonNoteLength {
		rec.Label = strings.TrimSpace(string([]rune(rec.Label)[:MaxReasonNoteLength]))
	}

	seen := map[string]bool{}
	for i, in := range req.Keys {
		ks, err := ParseGrantKeys(in.PublicKey, "")
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i+1, err)
		}
		if len(ks) != 1 {
			return nil, fmt.Errorf("key %d: give exactly one public key", i+1)
		}
		k := ks[0]
		if k.Problem != "" {
			return nil, fmt.Errorf("key %s: %s", k.Fingerprint, k.Problem)
		}
		if seen[k.Fingerprint] {
			return nil, fmt.Errorf("key %s is listed twice", k.Fingerprint)
		}
		seen[k.Fingerprint] = true
		comment := strings.TrimSpace(in.Comment)
		if err := ValidateGrantComment(comment); err != nil {
			return nil, fmt.Errorf("key %s: %w", k.Fingerprint, err)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("key %d: %w", i+1, err)
		}
		rec.Keys = append(rec.Keys, GrantedKey{
			Fingerprint: k.Fingerprint,
			Type:        k.Type,
			Bits:        k.Bits,
			Comment:     comment,
			Line:        authkeys.FormatLine(rec.Options, pub, comment),
		})
	}
	return rec, nil
}
