// Package health checks the user's local SSH keys for weaknesses: old or
// short key types, missing passphrases, keys older than the reminder
// threshold and loose file permissions. It only reads; FixPermissions is the
// one function that changes anything, and only file modes.
package health

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/keys"
)

// Severity ranks a finding.
type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
	SeverityLow    Severity = "low"
)

// Check names, in Finding.Check.
const (
	CheckDSA            = "dsa"
	CheckRSATooShort    = "rsa_too_short"
	CheckRSAShort       = "rsa_short"
	CheckNoPassphrase   = "no_passphrase"
	CheckOld            = "old"
	CheckKeyPermissions = "key_permissions"
	CheckDirPermissions = "dir_permissions"
	CheckECDSA          = "ecdsa"
)

// Actions a finding can offer, in Finding.Action.
const (
	// ActionRotate: rotating the key (to Ed25519) resolves the finding.
	ActionRotate = "rotate"
	// ActionFixPermissions: FixPermissions resolves the finding (Unix only).
	ActionFixPermissions = "fix_permissions"
)

// Finding is one problem with a local key or with the SSH directory.
type Finding struct {
	// KeyPath is the private key the finding is about, or "" for a
	// finding about the SSH directory itself.
	KeyPath  string   `json:"keyPath"`
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	// Message is a one-line explanation for the user.
	Message string `json:"message"`
	// Action is ActionRotate, ActionFixPermissions or "".
	Action string `json:"action"`
	// Mode is the file mode found, for permission findings (for example
	// 0644); 0 otherwise.
	Mode uint32 `json:"mode"`
}

// PermissionChecks reports whether file permission checks apply on this
// system. Windows protects ~/.ssh with ACLs, not Unix modes.
func PermissionChecks() bool { return runtime.GOOS != "windows" }

// Check returns the findings for keys, most severe first. sshDir is the SSH
// directory (~/.ssh); file permissions are checked only when it is not empty
// and on Unix. now and threshold decide which keys count as old; a
// threshold of zero or less disables the age check.
func Check(ks []keys.LocalKey, sshDir string, now time.Time, threshold time.Duration) []Finding {
	var out []Finding
	perms := sshDir != "" && PermissionChecks()

	if perms {
		if fi, err := os.Stat(sshDir); err == nil && fi.IsDir() && fi.Mode().Perm()&0o022 != 0 {
			out = append(out, Finding{
				Check:    CheckDirPermissions,
				Severity: SeverityHigh,
				Message:  fmt.Sprintf("%s can be written by other users (mode %04o). Anyone who can write there can replace your keys or config.", displayDir(sshDir), fi.Mode().Perm()),
				Action:   ActionFixPermissions,
				Mode:     uint32(fi.Mode().Perm()),
			})
		}
	}

	for _, k := range ks {
		out = append(out, keyFindings(k, now, threshold)...)
		if perms {
			if fi, err := os.Stat(k.PrivatePath); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
				out = append(out, Finding{
					KeyPath:  k.PrivatePath,
					Check:    CheckKeyPermissions,
					Severity: SeverityHigh,
					Message:  fmt.Sprintf("The private key file can be read by other users (mode %04o). OpenSSH refuses to use it until only you can read it.", fi.Mode().Perm()),
					Action:   ActionFixPermissions,
					Mode:     uint32(fi.Mode().Perm()),
				})
			}
		}
	}

	rank := map[Severity]int{SeverityHigh: 0, SeverityMedium: 1, SeverityLow: 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out
}

// keyFindings are the findings that need only the key's metadata.
func keyFindings(k keys.LocalKey, now time.Time, threshold time.Duration) []Finding {
	var out []Finding
	add := func(check string, sev Severity, action, msg string) {
		out = append(out, Finding{KeyPath: k.PrivatePath, Check: check, Severity: sev, Message: msg, Action: action})
	}

	switch {
	case isDSA(k):
		add(CheckDSA, SeverityHigh, ActionRotate, "DSA keys are insecure and disabled in current OpenSSH; servers may stop accepting this key.")
	case k.Type == keys.KeyRSA && k.Bits > 0 && k.Bits < 2048:
		add(CheckRSATooShort, SeverityHigh, ActionRotate, fmt.Sprintf("A %d-bit RSA key is too short to be considered secure.", k.Bits))
	case k.Type == keys.KeyRSA && k.Bits >= 2048 && k.Bits < 3072:
		add(CheckRSAShort, SeverityMedium, ActionRotate, fmt.Sprintf("A %d-bit RSA key is below the 3072 bits recommended today.", k.Bits))
	case k.Type == keys.KeyECDSA && !k.Hardware:
		add(CheckECDSA, SeverityLow, ActionRotate, "ECDSA keys use NIST curves; Ed25519 is the preferred modern choice.")
	}

	// A hardware key's file is only a handle; the secret stays on the
	// device, so a passphrase adds little.
	if !k.Encrypted && !k.Hardware && (k.Type != keys.KeyUnsupported || isDSA(k)) {
		add(CheckNoPassphrase, SeverityMedium, ActionRotate, "The private key has no passphrase, so anyone who gets a copy of the file can use it.")
	}

	if threshold > 0 && !k.ModTime.IsZero() && k.ModTime.Year() > 1 {
		if age := now.Sub(k.ModTime); age > threshold {
			add(CheckOld, SeverityMedium, ActionRotate, fmt.Sprintf("%s is %s old, past your reminder of %s.", filepath.Base(k.PrivatePath), Age(age), days(threshold)))
		}
	}
	return out
}

// isDSA reports whether k is a DSA key, which keys.Scan lists as
// unsupported.
func isDSA(k keys.LocalKey) bool {
	if k.PublicKey != nil {
		return k.PublicKey.Type() == "ssh-dss"
	}
	return strings.HasPrefix(k.AuthorizedLine, "ssh-dss ")
}

// Age renders a duration as a rounded age: "5 days", "8 months", "7 years".
func Age(d time.Duration) string {
	n := int(d.Hours() / 24)
	switch {
	case n < 60:
		return plural(n, "day")
	case n < 730:
		return plural(int(float64(n)/30.44), "month")
	default:
		return plural(int(float64(n)/365.25), "year")
	}
}

func days(d time.Duration) string { return plural(int(d.Hours()/24), "day") }

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// displayDir shows the SSH directory as ~/.ssh when it is the usual one.
func displayDir(dir string) string {
	if home, err := os.UserHomeDir(); err == nil && filepath.Clean(dir) == filepath.Join(home, ".ssh") {
		return "~/.ssh"
	}
	return dir
}
