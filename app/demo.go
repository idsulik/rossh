package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/settings"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// Demo mode runs the whole UI flow against canned, in-memory data: two local
// keys, thirteen fictional hosts (example.com names, 203.0.113.0/24 documentation
// addresses) and simulated rotations with realistic delays. It never reads or
// writes ~/.ssh or the data directory and never opens a network connection.
// The README screenshots are taken in this mode.
//
// Scripted behavior:
//   - id_rsa (2019, encrypted) is trusted by seven hosts; starting its
//     rotation asks for its passphrase once (any non-empty passphrase
//     unlocks it).
//   - staging.example.com is not in known_hosts: the first connection asks
//     to trust its host key.
//   - legacy uses a custom AuthorizedKeysFile, so it is Unsupported.
//   - ci-runner fails to remove the old key on the first attempt (Partial);
//     a retry succeeds.
//   - Four hosts in an included config file fail to connect, one of each
//     common kind: backup times out (its note says it requires a VPN), mail
//     refuses the connection, build accepts none of the local keys and
//     analytics presents a host key that differs from known_hosts.
//   - Hosts added manually do not exist and time out.
//   - The hosts' authorized_keys also hold other people's and services'
//     keys (demoForeign) for the audit. Removing a key works like the
//     engine: legacy is skipped by a lockout guard (its login key is not in
//     the file), a host whose login key is the key being removed is skipped,
//     and web-2 fails its first verification after a removal, so the lines
//     are put back (a retry succeeds).
//   - Grant access: the fictional GitHub user casey-dev has two keys (no
//     request leaves the machine). web-1 already has casey's first key, so
//     it reports "already present"; db-1 runs OpenSSH 7.9, so a grant with
//     an expiry date skips it; api fails its first verification after a
//     grant, so the lines are taken out again (a retry succeeds). A past
//     grant gave an intern a key that expires soon, and bastion holds an
//     old laptop key that has expired; both show in the audit.
//   - Host notes are kept in memory; "Open in editor" and "Reload" only
//     show a notice in the UI.

// Public halves of throwaway keys generated for the demo. Their private
// halves were discarded.
const (
	demoRSALine        = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDd5GQfV+sAz/R/lsqUjLVJd4srEis6I/p9kWcUPdd0L40r5yrt//8JCI5KJuiMegSLCZYwmTW1wXHPqx3OUODixS1kMsPksX9RG2ZsO+gk0/OoNki9tmCvayQjybW5DyAxmBKGD2c85/FfG/ki518IOt4EVmGNMBo1j2OuwxYCb1to+3F+Y8ILl2wpaJMRZ2uiaXog6gzmj1mwnceQHeEWI3kVVReOsFhxW7O1qcTp9Pan+YayETE9yKrbjvHtIOFBlJodAP/To38oreelAQyqm2aPCEYXJJ+2QA+OGJ5QAumRZRmMMlmUDQXRIgMHv6+FHVxlD3xmlZgLV/sJR7tx0WxdRN8VAUa+D/fTInKjSfK+hOwVHbwiFbDo1hMIHxw5KjbI6qczNXAh/ib+dOyMfdTVbNWbV7kWWua1wpv4ljmTFKrh8+kIkDEjgitbkUzyaPMFWajY4/AmPW19aPYC4N3s6U+tXVJ9t25DxbmaKqwweHUT1UO9+Lnj3dclp8c="
	demoEd25519Line    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMBPyhj1EPg0j85JnReLtP5xoOt1jZuNvlk0KbMH9gnt"
	demoOldEd25519Line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+rURAHhd7sQWfxOIpbQ8TQV7saHNa1JCzFG4VAVPdF"
	demoStagedLine     = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINnXpZqIewZAPsi9AYVQcoo/61JyZukd2cCTYFFxP0xv"

	demoUser    = "alex"
	demoComment = "alex@workstation"
	demoWorkers = 4
)

// Lines of other people's (and services') keys in the demo hosts'
// authorized_keys, by name. The public halves are throwaway keys whose
// private halves were discarded.
var demoForeign = map[string]string{
	// On five hosts; revoking it everywhere shows a guard skip (legacy) and
	// a failed-then-restored host (web-2).
	"contractor": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ0ABTa2nygcPBJa9fFuHZTZNV67z6OeMjyt7QzHF42r sam@contractor-laptop",
	"deploy-bot": `command="/usr/local/bin/deploy-hook",no-pty,no-port-forwarding ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQD6UNs3AkSsQTTyUEk/1QGWaTPDfLa1qarf3h+FrtA7jRx+2zsXLbYP+GIVgPorSdgOYm6l3utKMV0z++fZ3BPv/RBVJnWqVHKqUWnN+kjW4QtGxExvz2bD0Cdj9j0jeLDJwO8njceZ8sU/9gnS7T5QboZOVxFdoLQ1Yv6b6DCDSc87+zfjVkIuIZ4DtvReNf5QHz0NI3ebV8gkY9T41kZskcf53cCRCKWIIwsMs/wTQ7xR2jnrVvyKy583OFFdWQfEmTGG3Bw6M4NREVDVvwxaDDQcZ0VVveqJHn2KXVPn6w48cvA5izvG+uMJGh1QifNH6Fh07erZKFfir0OaODVm0VLAqq60Jm7OIdN1ZpF95wFdJYfFt3lD68CapSWVuiuntI9Z7tDoj9HMX9k2FIs3f6MN48G07zDRO73VKiytDqhcbfRPL2yxoDHHFMWisqrZU2Z8JoetMFDg5L5gQxyjeWa+mgN/qto4p5H5U6v5YmygsxzHGkoh4E/usioZa2s= deploy-bot@ci`,
	"backup":     `from="203.0.113.70" ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBt4gmfjPrRAB1uf9lKwbYTXDRiLOYkYN49iXmoL8f36Bs3Z3ILjJKqOv4XSNE6GOl0QKL3FOCi70P1L9wQcBqE= backup@nas`,
	"grafana":    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAzjmcXZy9BmeIwyerAyRidFPvHdieSxtMU77DK6Zhv2 grafana@monitoring",
	"old-laptop": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEygwsrxY2nxuMKPTsp4ax+v/InL8JY7DNgEt3JR+bnQ alex@old-macbook",
	"intern":     "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsN5s4BfEGzZvhGKXM/GSfXgDCEO9BSplZMCKIvAg59 robin@intern-laptop",
	// Removed from api and db-1 by a past remove job in the history.
	"former": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDb+s3I9OlW2htxh7sZgz20K4m4OYkcB+REnu+ad9xmr jordan@laptop",
	// The id_ed25519 that the finished rotation in the history replaced on
	// bastion and staging. It is still on other hosts: "yours, not on this
	// machine".
	"old-ed25519": demoOldEd25519Line + " " + demoComment,
}

// demoForeignFP returns the fingerprint of a demoForeign line.
func demoForeignFP(name string) string {
	_, _, _, fp := demoParseLine(demoForeign[name])
	return fp
}

// demoParseLine parses an authorized_keys line of the demo data.
func demoParseLine(line string) (ssh.PublicKey, string, string, string) {
	pub, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		panic(fmt.Sprintf("demo line %q: %v", line, err))
	}
	return pub, comment, strings.Join(options, ","), ssh.FingerprintSHA256(pub)
}

var (
	errDemoNotAllHostsDone   = errors.New("some hosts are not done; use force to finish anyway")
	errDemoNotAllTargetsDone = errors.New("some hosts or accounts are not done; use force to finish anyway")
)

// demoHost is a simulated server.
type demoHost struct {
	host      inventory.Host
	manual    *inventory.ManualHost // set for manual hosts
	hostKeyFP string
	known     bool  // the host key is in known_hosts
	dialErr   error // simulated network failure
	// authorized maps the fingerprints in ~/.ssh/authorized_keys to their
	// lines.
	authorized  map[string]string
	options     string // options on the user's lines, copied to new lines
	lineIndex   int    // where the user's line sits in the file
	unknownKeys int    // keys of other people in the file
	// authedWith is set for a host whose sshd reads another
	// AuthorizedKeysFile: logins work with this key, but the default file
	// does not list it.
	authedWith      string
	failRemovalOnce bool
	// failRemoveVerifyOnce makes the first verification after removing a
	// key fail, so the removed lines are put back (remove jobs).
	failRemoveVerifyOnce bool
	// failGrantVerifyOnce makes the first verification after a grant
	// fail, so the added lines are taken out again (grant jobs).
	failGrantVerifyOnce bool
	// serverVersion is the SSH version string the server sends.
	serverVersion string
	configFile    string // demo ssh_config file holding its Host block
	configLine    int    // line of its Host header in configFile
	explicitID    bool
}

// demoFinal remembers what finalising a job changed, so it can be reverted.
type demoFinal struct {
	archived       keys.LocalKey
	identities     map[string][]string // host ID → IdentityFiles before
	manualIdentity map[string]string   // manual host ID → IdentityFile before
}

type demoBackend struct {
	emit    emitFunc
	broker  *Broker
	home    string
	sshDir  string
	hostKey chan struct{} // serializes host key prompts

	mu       sync.Mutex
	keys     []keys.LocalKey
	hosts    []*demoHost
	jobs     map[string]*rotation.Job
	staged   map[string]keys.LocalKey // job ID → staged key
	stagedPW map[string]bool          // job ID → staged key is encrypted
	finals   map[string]*demoFinal
	unlocked map[string]bool // private paths whose passphrase was given
	active   activeSet
	notes    map[string]string // host ID → note
	settings settings.Settings
	// permsFixed records that "Fix permissions" ran, which clears the
	// simulated permission finding.
	permsFixed bool
	// accounts are the fictional Git hosting accounts (demo_accounts.go)
	// and cloud accounts (demo_cloud.go).
	accounts []*demoAccount
	// removals are the demo's key removal records, oldest first.
	removals []accounts.KeyRemoval
}

func newDemoBackend(emit emitFunc, broker *Broker, interrupted bool) *demoBackend {
	home := demoHome()
	d := &demoBackend{
		emit:     emit,
		broker:   broker,
		home:     home,
		sshDir:   filepath.Join(home, ".ssh"),
		hostKey:  make(chan struct{}, 1),
		jobs:     map[string]*rotation.Job{},
		staged:   map[string]keys.LocalKey{},
		stagedPW: map[string]bool{},
		finals:   map[string]*demoFinal{},
		unlocked: map[string]bool{},
		active:   activeSet{},
		notes:    map[string]string{},
		settings: settings.Defaults(),
	}
	d.seed(interrupted)
	d.seedAccounts()
	d.seedCloud()
	return d
}

func demoHome() string {
	switch runtime.GOOS {
	case "windows":
		return `C:\Users\` + demoUser
	case "darwin":
		return "/Users/" + demoUser
	default:
		return "/home/" + demoUser
	}
}

func (d *demoBackend) keyPath(name string) string { return filepath.Join(d.sshDir, name) }

func (d *demoBackend) defaultIdentities() []string {
	return []string{d.keyPath("id_ed25519"), d.keyPath("id_ecdsa"), d.keyPath("id_rsa")}
}

// seed builds the canned keys, hosts and job history.
func (d *demoBackend) seed(interrupted bool) {
	// Dates are relative to now, so id_rsa (about 7 years old) is always due
	// for rotation and id_ed25519 (about 8 months old) never is.
	now := time.Now().UTC().Truncate(time.Second)
	edMod := now.AddDate(0, -8, -3)
	rsaKey := demoLocalKey(d.keyPath("id_rsa"), demoRSALine, demoComment,
		now.AddDate(-7, -1, -12), true)
	edKey := demoLocalKey(d.keyPath("id_ed25519"), demoEd25519Line, demoComment,
		edMod, false)
	d.keys = []keys.LocalKey{edKey, rsaKey}
	rsaFP, edFP := rsaKey.Fingerprint, edKey.Fingerprint

	type spec struct {
		alias, hostName, user string
		port                  int
		jump                  []string
		explicitID            bool
		trusts                []keys.LocalKey
		unknown               int
		// foreign names the lines of demoForeign in the host's file.
		foreign []string
		options string
		// included hosts live in ~/.ssh/config.d/infra.conf and fail to
		// connect with dialErr (or, without one, accept no local key).
		included bool
		dialErr  func(addr string) error
	}
	specs := []spec{
		{alias: "bastion", hostName: "bastion.example.com", user: "ops", trusts: []keys.LocalKey{rsaKey, edKey}, foreign: []string{"contractor", "backup", "old-laptop"}},
		{alias: "web-1", hostName: "web-1.example.com", user: "deploy", jump: []string{"bastion"}, trusts: []keys.LocalKey{rsaKey}, foreign: []string{"contractor", "old-ed25519", "deploy-bot"}},
		{alias: "web-2", hostName: "web-2.example.com", user: "deploy", jump: []string{"bastion"}, trusts: []keys.LocalKey{rsaKey}, foreign: []string{"contractor", "deploy-bot"}},
		{alias: "api", hostName: "api.example.com", user: "deploy", port: 2222, trusts: []keys.LocalKey{rsaKey}, foreign: []string{"deploy-bot"}},
		{alias: "db-1", hostName: "203.0.113.40", user: "admin", jump: []string{"bastion"}, explicitID: true, trusts: []keys.LocalKey{rsaKey}, foreign: []string{"old-ed25519", "backup"}, options: `from="203.0.113.10",no-agent-forwarding`},
		{alias: "ci-runner", hostName: "ci-runner.example.com", user: "ci", trusts: []keys.LocalKey{rsaKey}, foreign: []string{"contractor", "old-laptop", "intern"}},
		{alias: "legacy", hostName: "203.0.113.60", user: "root", foreign: []string{"contractor", "intern"}},
		{alias: "staging", hostName: "staging.example.com", user: "deploy", trusts: []keys.LocalKey{edKey}},
		{alias: "backup", hostName: "203.0.113.70", user: "backup", included: true, unknown: 1, dialErr: func(addr string) error {
			return fmt.Errorf("ssh %s: no response within 20s: %w", addr, os.ErrDeadlineExceeded)
		}},
		{alias: "mail", hostName: "mail.example.com", user: "admin", included: true, dialErr: func(addr string) error {
			return fmt.Errorf("connect to %s: dial tcp 203.0.113.80:22: connect: %w", addr, syscall.ECONNREFUSED)
		}},
		{alias: "build", hostName: "build.example.com", user: "jenkins", included: true, unknown: 2},
		{alias: "analytics", hostName: "analytics.example.com", user: "deploy", included: true, dialErr: func(addr string) error {
			return fmt.Errorf("ssh deploy@%s: ssh: handshake failed: %w: analytics.example.com presented ssh-ed25519 key %s, but known_hosts lists ssh-ed25519 %s (~/.ssh/known_hosts:14); "+
				"the host may have been reinstalled or the connection may be intercepted",
				addr, hostkeys.ErrHostKeyMismatch, demoHostKeyFP("analytics-reinstalled"), demoHostKeyFP("analytics"))
		}},
	}
	rootConfig := filepath.Join(d.sshDir, "config")
	includedConfig := filepath.Join(d.sshDir, "config.d", "infra.conf")
	line, includedLine := 1, 1
	for i, s := range specs {
		port := s.port
		if port == 0 {
			port = 22
		}
		hc := sshconfig.HostConfig{
			Alias: s.alias, HostName: s.hostName, User: s.user, Port: port,
			IdentityFiles: d.defaultIdentities(), ProxyJump: s.jump,
		}
		if s.explicitID {
			hc.IdentityFiles = []string{rsaKey.PrivatePath}
			hc.IdentitiesOnly = true
		}
		dh := &demoHost{
			host:        inventory.Host{ID: "config:" + s.alias, Alias: s.alias, Source: inventory.SourceConfig, Config: hc},
			hostKeyFP:   demoHostKeyFP(s.alias),
			known:       s.alias != "staging",
			authorized:  map[string]string{},
			options:     s.options,
			lineIndex:   (i*3 + 1) % 5,
			unknownKeys: s.unknown,
			configFile:  rootConfig,
			configLine:  line,
			explicitID:  s.explicitID,
		}
		dh.serverVersion = demoServerVersion
		if s.included {
			dh.configFile, dh.configLine = includedConfig, includedLine
			includedLine += 4
			if s.dialErr != nil {
				dh.dialErr = s.dialErr(fmt.Sprintf("%s:%d", hc.HostName, port))
			}
			d.hosts = append(d.hosts, dh)
			continue
		}
		for _, k := range s.trusts {
			dh.authorized[k.Fingerprint] = withOptions(s.options, k.AuthorizedLine)
		}
		for _, name := range s.foreign {
			dh.authorized[demoForeignFP(name)] = demoForeign[name]
		}
		switch s.alias {
		case "legacy":
			dh.authedWith = rsaFP
		case "ci-runner":
			dh.failRemovalOnce = true
		case "web-2":
			dh.failRemoveVerifyOnce = true
		case "web-1":
			// Casey's first key is already here (grant: already present).
			_, _, _, caseyFP := demoParseLine(demoGitHubKeys[0])
			dh.authorized[caseyFP] = demoGitHubKeys[0] + " casey@laptop"
		case "db-1":
			dh.serverVersion = demoOldServerVersion
		case "api":
			dh.failGrantVerifyOnce = true
		case "bastion":
			// An old laptop key that has expired.
			expired := now.AddDate(0, -2, -3).Format("20060102")
			dh.authorized[demoForeignFP("old-laptop")] = `expiry-time="` + expired + `" ` + demoForeign["old-laptop"]
		}
		d.hosts = append(d.hosts, dh)
		line += 4 + len(s.jump)
		if s.port != 0 {
			line++
		}
		if s.explicitID {
			line += 2
		}
	}

	monitoring := &inventory.ManualHost{ID: "7f3a9c21e4b05d18", Alias: "monitoring", HostName: "203.0.113.90", User: "admin", IdentityFile: "~/.ssh/id_rsa"}
	d.hosts = append(d.hosts, &demoHost{
		host:          inventory.Host{ID: manualIDPrefix + monitoring.ID, Alias: "monitoring", Source: inventory.SourceManual, Config: d.manualConfig(*monitoring)},
		manual:        monitoring,
		hostKeyFP:     demoHostKeyFP("monitoring"),
		known:         true,
		serverVersion: demoServerVersion,
		authorized: map[string]string{
			rsaFP:                        rsaKey.AuthorizedLine,
			demoForeignFP("grafana"):     demoForeign["grafana"],
			demoForeignFP("old-ed25519"): demoForeign["old-ed25519"],
		},
		lineIndex: 0,
	})

	// A finished rotation produced the current id_ed25519. It was finalised
	// 151 seconds after it started, when the new key file was written.
	created := edMod.Add(-151 * time.Second)
	oldEd := demoLocalKey(d.keyPath("id_ed25519"), demoOldEd25519Line, demoComment,
		created.AddDate(-2, -9, -12), false)
	hist := &rotation.Job{
		ID:                appdata.Timestamp(created) + "-5c1e09ab",
		CreatedAt:         created,
		Kind:              rotation.JobKindRotate,
		State:             rotation.JobFinalized,
		OldKey:            keyRef(oldEd),
		NewType:           keys.KeyEd25519,
		Reason:            "Scheduled rotation",
		ReasonNote:        "Yearly key rotation",
		StagedPath:        oldEd.PrivatePath + rotation.StagedSuffix,
		NewFingerprint:    edFP,
		NewAuthorizedLine: edKey.AuthorizedLine,
		Finalize: &rotation.FinalizeRecord{
			ArchiveDir:      filepath.Join(d.sshDir, "rossh-archive", appdata.Timestamp(created.Add(151*time.Second))),
			LivePrivatePath: edKey.PrivatePath,
			AgentUpdated:    true,
		},
	}
	for i, alias := range []string{"bastion", "staging"} {
		dh := d.hostByAlias(alias)
		at := created.Add(time.Duration(20+i*9) * time.Second)
		hist.Hosts = append(hist.Hosts, rotation.HostJob{
			HostID:       dh.host.ID,
			Alias:        alias,
			Endpoint:     inventory.Endpoint(dh.host.Config),
			State:        rotation.HostDone,
			BackupPath:   ".ssh/authorized_keys.rossh-" + appdata.Timestamp(at.Add(-6*time.Second)),
			OldLines:     []string{oldEd.AuthorizedLine},
			OldLineIndex: dh.lineIndex,
			NewLine:      edKey.AuthorizedLine,
			UpdatedAt:    at,
		})
	}
	d.jobs[hist.ID] = hist
	d.finals[hist.ID] = &demoFinal{archived: oldEd}

	// A past removal took a departed colleague's key off two hosts.
	removed := now.AddDate(0, -1, -9).Add(-3 * time.Hour)
	formerFP := demoForeignFP("former")
	rem := &rotation.Job{
		ID:                appdata.Timestamp(removed) + "-9a41c7d2",
		CreatedAt:         removed,
		Kind:              rotation.JobKindRemove,
		State:             rotation.JobCompleted,
		RemoveFingerprint: formerFP,
		Reason:            "Team member left",
		ReasonNote:        "Offboarding ticket OPS-412",
	}
	for i, alias := range []string{"api", "db-1"} {
		dh := d.hostByAlias(alias)
		at := removed.Add(time.Duration(8+i*5) * time.Second)
		rem.Hosts = append(rem.Hosts, rotation.HostJob{
			HostID:         dh.host.ID,
			Alias:          alias,
			Endpoint:       inventory.Endpoint(dh.host.Config),
			State:          rotation.HostDone,
			BackupPath:     ".ssh/authorized_keys.rossh-" + appdata.Timestamp(at.Add(-3*time.Second)),
			OldLines:       []string{demoForeign["former"]},
			OldLineIndex:   2,
			OldLineIndexes: []int{2},
			VerifiedWith:   rsaFP,
			UpdatedAt:      at,
		})
	}
	d.jobs[rem.ID] = rem

	// A past grant gave an intern access to ci-runner until the end of
	// the internship.
	granted := now.AddDate(0, 0, -20).Add(-5 * time.Hour)
	internUntil := now.AddDate(0, 0, 45)
	internOpts := `expiry-time="` + internUntil.Format("20060102") + `"`
	internPub, _, _, internFP := demoParseLine(demoForeign["intern"])
	internLine := authkeys.FormatLine(internOpts, internPub, "robin@intern-laptop")
	if dh := d.hostByAlias("ci-runner"); dh != nil {
		dh.authorized[internFP] = internLine
		at := granted.Add(9 * time.Second)
		grantJob := &rotation.Job{
			ID:        appdata.Timestamp(granted) + "-3e7d51b0",
			CreatedAt: granted,
			Kind:      rotation.JobKindGrant,
			State:     rotation.JobCompleted,
			Grant: &rotation.GrantRecord{
				Keys:        []rotation.GrantedKey{{Fingerprint: internFP, Type: "ed25519", Bits: 256, Comment: "robin@intern-laptop", Line: internLine}},
				Options:     internOpts,
				Expires:     internUntil.Format(time.DateOnly),
				Label:       "Summer internship (OPS-388)",
				Source:      rotation.GrantSourceGitHub,
				GitHubLogin: "robin-intern",
			},
			Hosts: []rotation.HostJob{{
				HostID:        dh.host.ID,
				Alias:         "ci-runner",
				Endpoint:      inventory.Endpoint(dh.host.Config),
				State:         rotation.HostDone,
				BackupPath:    ".ssh/authorized_keys.rossh-" + appdata.Timestamp(at.Add(-4*time.Second)),
				GrantLines:    []string{internLine},
				ServerVersion: demoServerVersion,
				UpdatedAt:     at,
			}},
		}
		d.jobs[grantJob.ID] = grantJob
	}

	d.notes["config:backup"] = "Requires VPN"

	if interrupted {
		d.seedInterrupted(edKey)
	}
}

// seedInterrupted adds a rotation of id_ed25519 that stopped half-way:
// bastion is done, staging has both keys and was interrupted.
func (d *demoBackend) seedInterrupted(edKey keys.LocalKey) {
	created := time.Now().UTC().Add(-20 * time.Hour).Truncate(time.Second)
	stagedPath := edKey.PrivatePath + rotation.StagedSuffix
	newComment := authkeys.NextComment(edKey.Comment, created)
	staged := demoLocalKey(stagedPath, demoStagedLine, newComment, created, true)
	job := &rotation.Job{
		ID:                appdata.Timestamp(created) + "-e2b4d870",
		CreatedAt:         created,
		Kind:              rotation.JobKindRotate,
		State:             rotation.JobRunning,
		OldKey:            keyRef(edKey),
		NewType:           keys.KeyEd25519,
		Reason:            "Lost or replaced device",
		StagedPath:        stagedPath,
		NewFingerprint:    staged.Fingerprint,
		NewAuthorizedLine: staged.AuthorizedLine,
	}
	for i, alias := range []string{"bastion", "staging"} {
		dh := d.hostByAlias(alias)
		at := created.Add(time.Duration(4+i*3) * time.Second)
		h := rotation.HostJob{
			HostID:       dh.host.ID,
			Alias:        alias,
			Endpoint:     inventory.Endpoint(dh.host.Config),
			BackupPath:   ".ssh/authorized_keys.rossh-" + appdata.Timestamp(at.Add(-2*time.Second)),
			OldLines:     []string{dh.authorized[edKey.Fingerprint]},
			OldLineIndex: dh.lineIndex,
			NewLine:      withOptions(dh.options, staged.AuthorizedLine),
			UpdatedAt:    at,
		}
		dh.authorized[staged.Fingerprint] = h.NewLine
		if alias == "bastion" {
			h.State = rotation.HostDone
			delete(dh.authorized, edKey.Fingerprint)
		} else {
			h.State = rotation.HostNewAdded
			h.Error = "interrupted (context canceled); resume the job to continue"
		}
		job.Hosts = append(job.Hosts, h)
	}
	d.jobs[job.ID] = job
	d.staged[job.ID] = staged
	d.stagedPW[job.ID] = true
}

// demoLocalKey describes a canned key from its public line.
func demoLocalKey(path, line, comment string, mod time.Time, encrypted bool) keys.LocalKey {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		panic(fmt.Sprintf("demo key %s: %v", path, err))
	}
	return localKeyFor(path, pub, comment, mod, encrypted)
}

func localKeyFor(path string, pub ssh.PublicKey, comment string, mod time.Time, encrypted bool) keys.LocalKey {
	t, bits := keyTypeBits(pub)
	auth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		auth += " " + comment
	}
	return keys.LocalKey{
		PrivatePath:    path,
		PublicPath:     path + ".pub",
		Type:           t,
		Bits:           bits,
		Fingerprint:    ssh.FingerprintSHA256(pub),
		Comment:        comment,
		ModTime:        mod,
		Encrypted:      encrypted,
		AuthorizedLine: auth,
		PublicKey:      pub,
	}
}

func keyTypeBits(pub ssh.PublicKey) (keys.KeyType, int) {
	switch {
	case pub.Type() == ssh.KeyAlgoED25519:
		return keys.KeyEd25519, 256
	case pub.Type() == ssh.KeyAlgoRSA:
		if c, ok := pub.(ssh.CryptoPublicKey); ok {
			if k, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok {
				return keys.KeyRSA, k.N.BitLen()
			}
		}
		return keys.KeyRSA, 0
	case strings.HasPrefix(pub.Type(), "ecdsa-sha2-"):
		if c, ok := pub.(ssh.CryptoPublicKey); ok {
			if k, ok := c.CryptoPublicKey().(*ecdsa.PublicKey); ok {
				return keys.KeyECDSA, k.Curve.Params().BitSize
			}
		}
		return keys.KeyECDSA, 0
	}
	return keys.KeyUnsupported, 0
}

func keyRef(k keys.LocalKey) rotation.KeyRef {
	return rotation.KeyRef{PrivatePath: k.PrivatePath, PublicPath: k.PublicPath, Fingerprint: k.Fingerprint, Type: k.Type}
}

// demoHostKeyFP returns a stable, made-up host key fingerprint.
func demoHostKeyFP(alias string) string {
	sum := sha256.Sum256([]byte("rossh demo host key " + alias))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func withOptions(options, line string) string {
	if options == "" {
		return line
	}
	return options + " " + line
}

// knownHostsName formats a host as known_hosts does.
func knownHostsName(hc sshconfig.HostConfig) string {
	if hc.Port == 22 || hc.Port == 0 {
		return hc.HostName
	}
	return "[" + hc.HostName + "]:" + strconv.Itoa(hc.Port)
}

func (d *demoBackend) expandHome(p string) string {
	if p == "~" {
		return d.home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(d.home, p[2:])
	}
	return p
}

// manualConfig mirrors the inventory's defaults for manual hosts.
func (d *demoBackend) manualConfig(m inventory.ManualHost) sshconfig.HostConfig {
	alias := m.Alias
	if alias == "" {
		alias = m.HostName
	}
	hc := sshconfig.HostConfig{Alias: alias, HostName: m.HostName, User: demoUser, Port: 22, IdentityFiles: d.defaultIdentities()}
	if m.User != "" {
		hc.User = m.User
	}
	if m.Port > 0 {
		hc.Port = m.Port
	}
	if m.IdentityFile != "" {
		hc.IdentityFiles = []string{d.expandHome(m.IdentityFile)}
	}
	for _, hop := range strings.Split(m.ProxyJump, ",") {
		if hop = strings.TrimSpace(hop); hop != "" && !strings.EqualFold(hop, "none") {
			hc.ProxyJump = append(hc.ProxyJump, hop)
		}
	}
	return hc
}

func (d *demoBackend) hostByAlias(alias string) *demoHost {
	for _, h := range d.hosts {
		if h.host.Alias == alias {
			return h
		}
	}
	return nil
}

func (d *demoBackend) hostByID(id string) *demoHost {
	for _, h := range d.hosts {
		if h.host.ID == id {
			return h
		}
	}
	return nil
}

func (d *demoBackend) keyIndexLocked(path string) int {
	path = filepath.Clean(path)
	return slices.IndexFunc(d.keys, func(k keys.LocalKey) bool { return k.PrivatePath == path })
}

func (d *demoBackend) sortKeysLocked() {
	sort.Slice(d.keys, func(i, j int) bool { return d.keys[i].PrivatePath < d.keys[j].PrivatePath })
}

func (d *demoBackend) emitJobLocked(j *rotation.Job) {
	d.emit(EventJobUpdate, j.Clone())
}

func (d *demoBackend) untrack(jobID string) {
	d.mu.Lock()
	delete(d.active, jobID)
	d.mu.Unlock()
}

// pause waits a random time between minMS and maxMS milliseconds.
func pause(ctx context.Context, minMS, maxMS int) error {
	t := time.NewTimer(time.Duration(minMS+mrand.IntN(maxMS-minMS+1)) * time.Millisecond)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ---- keys and hosts ----

func (d *demoBackend) listKeys() ([]keys.LocalKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.keys), nil
}

func (d *demoBackend) listHosts() ([]inventory.Host, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inventoryLocked(), nil
}

// inventoryLocked returns the demo inventory: the config and manual hosts,
// then the cloud hosts of accounts that still exist (renaming an account or
// changing its default user updates them), with config and manual hosts
// tagged with the VMs that are the same server.
func (d *demoBackend) inventoryLocked() []inventory.Host {
	out := make([]inventory.Host, 0, len(d.hosts))
	live := map[string]inventory.Host{}
	for _, h := range d.cloudHostsLocked() {
		live[h.ID] = h
	}
	alsoIn := d.alsoInLocked()
	for _, dh := range d.hosts {
		if dh.host.Source == inventory.SourceCloud {
			h, ok := live[dh.host.ID]
			if !ok {
				continue
			}
			dh.host = h
		}
		h := dh.host
		h.Config.IdentityFiles = slices.Clone(h.Config.IdentityFiles)
		h.Config.ProxyJump = slices.Clone(h.Config.ProxyJump)
		h.AlsoIn = slices.Clone(alsoIn[h.ID])
		out = append(out, h)
	}
	inventory.MarkDuplicates(out)
	return out
}

// visibleHostsLocked returns the demo servers that are in the inventory
// (a cloud account that was removed takes its VMs with it).
func (d *demoBackend) visibleHostsLocked() []*demoHost {
	in := map[string]bool{}
	for _, h := range d.inventoryLocked() {
		in[h.ID] = true
	}
	var out []*demoHost
	for _, dh := range d.hosts {
		if in[dh.host.ID] {
			out = append(out, dh)
		}
	}
	return out
}

func (d *demoBackend) listManualHosts() ([]inventory.ManualHost, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []inventory.ManualHost
	for _, dh := range d.hosts {
		if dh.manual != nil {
			out = append(out, *dh.manual)
		}
	}
	return out, nil
}

func (d *demoBackend) saveManualHost(h inventory.ManualHost) (inventory.ManualHost, error) {
	h.Alias = strings.TrimSpace(h.Alias)
	h.HostName = strings.TrimSpace(h.HostName)
	h.User = strings.TrimSpace(h.User)
	h.IdentityFile = strings.TrimSpace(h.IdentityFile)
	h.ProxyJump = strings.TrimSpace(h.ProxyJump)
	switch {
	case h.HostName == "":
		return inventory.ManualHost{}, errors.New("manual host: host name is required")
	case strings.ContainsAny(h.HostName+h.Alias+h.User, " \t\r\n"):
		return inventory.ManualHost{}, errors.New("manual host: host name, alias and user must not contain spaces")
	case h.Port < 0 || h.Port > 65535:
		return inventory.ManualHost{}, fmt.Errorf("manual host: port %d is out of range", h.Port)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if h.ID != "" {
		for _, dh := range d.hosts {
			if dh.manual != nil && dh.manual.ID == h.ID {
				m := h
				dh.manual = &m
				dh.host.Alias = d.manualConfig(h).Alias
				dh.host.Config = d.manualConfig(h)
				return h, nil
			}
		}
	} else {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return inventory.ManualHost{}, err
		}
		h.ID = hex.EncodeToString(b[:])
	}
	m := h
	hc := d.manualConfig(h)
	d.hosts = append(d.hosts, &demoHost{
		host:       inventory.Host{ID: manualIDPrefix + h.ID, Alias: hc.Alias, Source: inventory.SourceManual, Config: hc},
		manual:     &m,
		hostKeyFP:  demoHostKeyFP(hc.Alias),
		authorized: map[string]string{},
		dialErr:    fmt.Errorf("connect to %[1]s:%[2]d: dial tcp %[1]s:%[2]d: %[3]w", hc.HostName, hc.Port, os.ErrDeadlineExceeded),
	})
	return h, nil
}

func (d *demoBackend) deleteManualHost(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, dh := range d.hosts {
		if dh.manual != nil && dh.manual.ID == id {
			d.hosts = slices.Delete(d.hosts, i, i+1)
			return nil
		}
	}
	return fmt.Errorf("%w: %q", inventory.ErrManualHostNotFound, id)
}

// ---- simulated connections ----

// offeredLocked lists the fingerprints the credential chain offers: the
// local keys (Ed25519 first, as an agent typically holds them), then the
// staged keys of unfinished jobs.
func (d *demoBackend) offeredLocked() []string {
	var ed, other, staged []string
	for _, k := range d.keys {
		if k.Type == keys.KeyEd25519 {
			ed = append(ed, k.Fingerprint)
		} else {
			other = append(other, k.Fingerprint)
		}
	}
	for id, k := range d.staged {
		if j := d.jobs[id]; j != nil && (j.State == rotation.JobRunning || j.State == rotation.JobAwaitingFinalize) {
			staged = append(staged, k.Fingerprint)
		}
	}
	sort.Strings(staged)
	return append(append(ed, other...), staged...)
}

// dial simulates connecting and logging in, and returns the fingerprint of
// the key that authenticated.
func (d *demoBackend) dial(ctx context.Context, dh *demoHost) (string, error) {
	if err := pause(ctx, 350, 1100); err != nil {
		return "", err
	}
	d.mu.Lock()
	dialErr := dh.dialErr
	d.mu.Unlock()
	if dialErr != nil {
		if err := pause(ctx, 1500, 2500); err != nil {
			return "", err
		}
		return "", dialErr
	}
	if err := d.confirmHostKey(ctx, dh); err != nil {
		return "", err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if dh.authedWith != "" {
		return dh.authedWith, nil
	}
	for _, fp := range d.offeredLocked() {
		if _, ok := dh.authorized[fp]; ok {
			return fp, nil
		}
	}
	hc := dh.host.Config
	return "", fmt.Errorf("ssh %s@%s:%d: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain", hc.User, hc.HostName, hc.Port)
}

// confirmHostKey asks the user to trust an unknown host key, one prompt at
// a time, as the real verifier does.
func (d *demoBackend) confirmHostKey(ctx context.Context, dh *demoHost) error {
	d.mu.Lock()
	known := dh.known
	d.mu.Unlock()
	if known {
		return nil
	}
	select {
	case d.hostKey <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-d.hostKey }()

	d.mu.Lock()
	known, host, fp := dh.known, knownHostsName(dh.host.Config), dh.hostKeyFP
	d.mu.Unlock()
	if known {
		return nil
	}
	ok, _, err := d.broker.Ask(ctx, Prompt{Kind: PromptHostKey, Host: host, Fingerprint: fp})
	if err != nil {
		return fmt.Errorf("confirm host key for %s: %w", host, err)
	}
	if !ok {
		return fmt.Errorf("%s: ssh: handshake failed: %w: %s (ssh-ed25519 %s)", host, hostkeys.ErrHostKeyRejected, host, fp)
	}
	d.mu.Lock()
	dh.known = true
	d.mu.Unlock()
	return nil
}

// unlock asks for the passphrase of an encrypted key once per session. Any
// non-empty passphrase is accepted.
func (d *demoBackend) unlock(ctx context.Context, path string, encrypted bool) error {
	d.mu.Lock()
	done := !encrypted || d.unlocked[path]
	d.mu.Unlock()
	if done {
		return nil
	}
	for attempt := 1; attempt <= 3; attempt++ {
		ok, secret, err := d.broker.Ask(ctx, Prompt{Kind: PromptPassphrase, KeyPath: path, Attempt: attempt})
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("passphrase for %s: %w", path, ErrPromptDeclined)
		}
		if secret != "" {
			if err := pause(ctx, 250, 500); err != nil {
				return err
			}
			d.mu.Lock()
			d.unlocked[path] = true
			d.mu.Unlock()
			return nil
		}
	}
	return fmt.Errorf("%s: %w after 3 attempts", path, keys.ErrWrongPassphrase)
}

// ---- probe ----

func (d *demoBackend) probe() (probeRun, error) {
	d.mu.Lock()
	local := slices.Clone(d.keys)
	hosts := d.visibleHostsLocked()
	d.mu.Unlock()
	return func(ctx context.Context, onResult func(probe.HostResult)) probe.Matrix {
		results := make([]probe.HostResult, len(hosts))
		var mu sync.Mutex
		next := make(chan int)
		var wg sync.WaitGroup
		for range min(demoWorkers, len(hosts)) {
			wg.Go(func() {
				for i := range next {
					r := d.probeHost(ctx, hosts[i], local)
					mu.Lock()
					results[i] = r
					onResult(r)
					mu.Unlock()
				}
			})
		}
		for i := range hosts {
			next <- i
		}
		close(next)
		wg.Wait()
		return probe.Matrix{Keys: local, Hosts: results}
	}, nil
}

func (d *demoBackend) probeHost(ctx context.Context, dh *demoHost, local []keys.LocalKey) probe.HostResult {
	r := probe.HostResult{HostID: dh.host.ID, TrustedLocal: []string{}, Keys: []probe.KeyEntry{}}
	fail := func(err error) probe.HostResult {
		r.Error = err.Error()
		r.ErrorKind = probe.ErrorKindOf(err)
		return r
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	authed, err := d.dial(ctx, dh)
	if err != nil {
		return fail(err)
	}
	r.Reachable = true
	r.AuthedWith = authed
	d.mu.Lock()
	r.ServerVersion = dh.serverVersion
	d.mu.Unlock()
	if err := pause(ctx, 150, 450); err != nil {
		return fail(err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	localSet := map[string]bool{}
	for _, k := range local {
		localSet[k.Fingerprint] = true
		if _, ok := dh.authorized[k.Fingerprint]; ok {
			r.TrustedLocal = append(r.TrustedLocal, k.Fingerprint)
		}
	}
	r.UnknownKeys = dh.unknownKeys
	for fp := range dh.authorized {
		if !localSet[fp] {
			r.UnknownKeys++
		}
	}
	r.Keys = probe.KeyEntries([]byte(d.fileLocked(dh)))
	if _, ok := dh.authorized[authed]; !ok {
		r.Unsupported = probe.ReasonKeyNotInFile
	}
	return r
}

// ---- rotation ----

// fileLocked renders a host's simulated authorized_keys: its lines in a
// stable order.
func (d *demoBackend) fileLocked(dh *demoHost) string {
	lines := make([]string, 0, len(dh.authorized))
	for _, l := range dh.authorized {
		lines = append(lines, l)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

func inProgress(s rotation.HostState) bool {
	switch s {
	case rotation.HostPending, rotation.HostBackedUp, rotation.HostNewAdded, rotation.HostVerified, rotation.HostRemoving, rotation.HostGranting:
		return true
	}
	return false
}

func touched(s rotation.HostState) bool {
	switch s {
	case rotation.HostNewAdded, rotation.HostVerified, rotation.HostPartial, rotation.HostDone:
		return true
	}
	return false
}

func (d *demoBackend) unfinishedJobLocked(oldPath, staged string) error {
	for _, j := range d.jobs {
		if j.State != rotation.JobRunning && j.State != rotation.JobAwaitingFinalize {
			continue
		}
		if j.OldKey.PrivatePath == oldPath || j.StagedPath == staged {
			return fmt.Errorf("job %s is still rotating %s; finish or revert it first", j.ID, oldPath)
		}
	}
	return nil
}

func (d *demoBackend) startRotation(ctx context.Context, req rotation.StartRequest) (string, error) {
	if req.KeyPath == "" {
		return "", errors.New("no key selected")
	}
	if len(req.HostIDs) == 0 && len(req.AccountIDs) == 0 {
		return "", errors.New("no hosts or accounts selected")
	}
	newType := req.NewType
	if newType == "" {
		newType = keys.KeyEd25519
	}
	switch newType {
	case keys.KeyEd25519, keys.KeyRSA, keys.KeyECDSA:
	default:
		return "", fmt.Errorf("unsupported key type %q", newType)
	}

	d.mu.Lock()
	ki := d.keyIndexLocked(req.KeyPath)
	if ki < 0 {
		d.mu.Unlock()
		return "", fmt.Errorf("read the key to rotate: open %s: no such file or directory", req.KeyPath)
	}
	old := d.keys[ki]
	if old.Hardware || old.Type == keys.KeyUnsupported {
		d.mu.Unlock()
		return "", errors.New("this key cannot be rotated by rossh")
	}
	inv := d.inventoryLocked()
	byID := map[string]inventory.Host{}
	for _, h := range inv {
		byID[h.ID] = h
	}
	var selected []inventory.Host
	seen := map[string]string{}
	for _, id := range req.HostIDs {
		h, ok := byID[id]
		if !ok {
			d.mu.Unlock()
			return "", fmt.Errorf("unknown host %q", id)
		}
		if other, dup := seen[h.Endpoint]; dup {
			d.mu.Unlock()
			return "", fmt.Errorf("%w: %s and %s (%s)", rotation.ErrDuplicateEndpoint, other, h.Alias, h.Endpoint)
		}
		seen[h.Endpoint] = h.Alias
		selected = append(selected, h)
	}
	staged := old.PrivatePath + rotation.StagedSuffix
	err := d.unfinishedJobLocked(old.PrivatePath, staged)
	d.mu.Unlock()
	if err != nil {
		return "", err
	}

	if err := d.unlock(ctx, old.PrivatePath, old.Encrypted); err != nil {
		return "", err
	}
	now := time.Now()
	accountJobs, err := d.prepareDemoAccounts(ctx, req.AccountIDs, old.Fingerprint, now)
	if err != nil {
		return "", err
	}
	priv, _, pub, err := keys.Generate(newType, req.Bits, authkeys.NextComment(old.Comment, now), []byte(req.Passphrase))
	if err != nil {
		return "", err
	}
	clear(priv)
	if err := pause(ctx, 300, 700); err != nil {
		return "", err
	}
	newKey := localKeyFor(staged, pub, authkeys.NextComment(old.Comment, now), now, req.Passphrase != "")

	var rb [4]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return "", err
	}
	job := &rotation.Job{
		ID:                appdata.Timestamp(now) + "-" + hex.EncodeToString(rb[:]),
		CreatedAt:         now.UTC(),
		Kind:              rotation.JobKindRotate,
		State:             rotation.JobRunning,
		OldKey:            keyRef(old),
		NewType:           newType,
		NewBits:           req.Bits,
		StagedPath:        staged,
		NewFingerprint:    newKey.Fingerprint,
		NewAuthorizedLine: newKey.AuthorizedLine,
	}
	job.Reason, job.ReasonNote = rotation.NormalizeReason(req.Reason, req.ReasonNote)
	for _, h := range selected {
		job.Hosts = append(job.Hosts, rotation.HostJob{
			HostID: h.ID, Alias: h.Alias, Endpoint: h.Endpoint,
			State: rotation.HostPending, UpdatedAt: now.UTC(),
		})
	}
	job.Accounts = accountJobs

	d.mu.Lock()
	if err := d.unfinishedJobLocked(old.PrivatePath, staged); err != nil {
		d.mu.Unlock()
		return "", err
	}
	d.jobs[job.ID] = job
	d.staged[job.ID] = newKey
	d.stagedPW[job.ID] = req.Passphrase != ""
	d.unlocked[staged] = true
	d.active[job.ID] = true
	d.emitJobLocked(job)
	d.mu.Unlock()

	idx := make([]int, len(job.Hosts))
	for i := range idx {
		idx[i] = i
	}
	accIdx := make([]int, len(job.Accounts))
	for i := range accIdx {
		accIdx[i] = i
	}
	go func() {
		defer d.untrack(job.ID)
		d.runTargets(ctx, job.ID, idx, accIdx)
	}()
	return job.ID, nil
}

func (d *demoBackend) resumeJob(ctx context.Context, jobID string) error {
	return d.rerun(ctx, jobID, func(j *rotation.Job) ([]int, []int, error) {
		var idx, accIdx []int
		for i, h := range j.Hosts {
			if inProgress(h.State) {
				idx = append(idx, i)
			}
		}
		for i, a := range j.Accounts {
			if inProgress(a.State) {
				accIdx = append(accIdx, i)
			}
		}
		return idx, accIdx, nil
	})
}

func (d *demoBackend) retryHosts(ctx context.Context, jobID string, hostIDs []string) error {
	if len(hostIDs) == 0 {
		return errors.New("no hosts selected")
	}
	return d.rerun(ctx, jobID, func(j *rotation.Job) ([]int, []int, error) {
		idx, err := demoRetryHosts(j, hostIDs)
		return idx, nil, err
	})
}

// demoRetryHosts selects the hosts of a retry.
func demoRetryHosts(j *rotation.Job, hostIDs []string) ([]int, error) {
	var idx []int
	seen := map[int]bool{}
	for _, id := range hostIDs {
		i := slices.IndexFunc(j.Hosts, func(h rotation.HostJob) bool { return h.HostID == id })
		switch {
		case i < 0:
			return nil, fmt.Errorf("host %q is not part of job %s", id, j.ID)
		case j.Hosts[i].State == rotation.HostRolledBack:
			return nil, fmt.Errorf("host %q was rolled back and cannot be retried", id)
		case j.Hosts[i].State == rotation.HostDone || seen[i]:
			continue
		}
		seen[i] = true
		idx = append(idx, i)
	}
	return idx, nil
}

// acquireLocked looks up a job and marks it as running in this process.
func (d *demoBackend) acquireLocked(jobID string) (*rotation.Job, error) {
	j, ok := d.jobs[jobID]
	if !ok {
		return nil, fmt.Errorf("job %s not found", jobID)
	}
	if d.active[jobID] {
		return nil, rotation.ErrJobBusy
	}
	d.active[jobID] = true
	return j, nil
}

func (d *demoBackend) rerun(ctx context.Context, jobID string, sel func(*rotation.Job) ([]int, []int, error)) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	open := j.State == rotation.JobRunning || j.State == rotation.JobAwaitingFinalize
	if !j.IsRotate() {
		open = j.State == rotation.JobRunning || j.State == rotation.JobCompleted
	}
	if !open {
		d.mu.Unlock()
		return fmt.Errorf("job %s is %s and can no longer be resumed or retried", j.ID, j.State)
	}
	idx, accIdx, err := sel(j)
	stagedPath, encrypted, hostOnly := j.StagedPath, d.stagedPW[jobID], !j.IsRotate()
	d.mu.Unlock()
	if err != nil {
		return err
	}

	if len(idx) == 0 && len(accIdx) == 0 {
		d.mu.Lock()
		j.State = ranState(j)
		d.emitJobLocked(j)
		d.mu.Unlock()
		return nil
	}
	if !hostOnly {
		if err := d.unlock(ctx, stagedPath, encrypted); err != nil {
			return fmt.Errorf("load the staged key: %w", err)
		}
	}
	d.mu.Lock()
	j.State = rotation.JobRunning
	d.emitJobLocked(j)
	d.mu.Unlock()
	d.runTargets(ctx, jobID, idx, accIdx)
	return ctx.Err()
}

// ranState is the state of a job whose hosts have all run once.
func ranState(j *rotation.Job) rotation.JobState {
	if !j.IsRotate() {
		return rotation.JobCompleted
	}
	return rotation.JobAwaitingFinalize
}

// runHosts runs the simulated host steps with a bounded worker pool, then
// marks the job as awaiting finalisation (a remove job: completed) unless
// ctx was cancelled.
func (d *demoBackend) runHosts(ctx context.Context, jobID string, idx []int) {
	d.runTargets(ctx, jobID, idx, nil)
}

// runTargets is runHosts followed by the account targets at accIdx.
func (d *demoBackend) runTargets(ctx context.Context, jobID string, idx, accIdx []int) {
	d.mu.Lock()
	step := d.hostStep
	switch {
	case d.jobs[jobID].IsRemove():
		step = d.removeStep
	case d.jobs[jobID].IsGrant():
		step = d.grantStep
	}
	d.mu.Unlock()
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(demoWorkers, len(idx)) {
		wg.Go(func() {
			for i := range next {
				step(ctx, jobID, i)
			}
		})
	}
feed:
	for _, i := range idx {
		select {
		case next <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(next)
	wg.Wait()
	if len(accIdx) > 0 && ctx.Err() == nil {
		d.runAccounts(ctx, jobID, accIdx)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	j := d.jobs[jobID]
	if ctx.Err() == nil {
		j.State = ranState(j)
	}
	d.emitJobLocked(j)
}

// demoStep updates one host of a job.
type demoStep struct {
	d     *demoBackend
	jobID string
	i     int
}

func (s *demoStep) update(f func(h *rotation.HostJob)) {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	j := s.d.jobs[s.jobID]
	f(&j.Hosts[s.i])
	j.Hosts[s.i].UpdatedAt = time.Now().UTC()
	s.d.emitJobLocked(j)
}

func (s *demoStep) set(state rotation.HostState, err error) {
	s.update(func(h *rotation.HostJob) {
		h.State = state
		h.Error = errText(err)
	})
}

func (s *demoStep) keep(err error) {
	s.update(func(h *rotation.HostJob) { h.Error = errText(err) })
}

func (s *demoStep) state() rotation.HostState {
	s.d.mu.Lock()
	defer s.d.mu.Unlock()
	return s.d.jobs[s.jobID].Hosts[s.i].State
}

// stop ends the step after a failure that changed nothing in this run.
func (s *demoStep) stop(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil:
		s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", ctx.Err()))
	case touched(s.state()):
		s.keep(err)
	default:
		s.set(rotation.HostFailed, err)
	}
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// hostStep simulates the engine's verify-before-remove state machine.
func (d *demoBackend) hostStep(ctx context.Context, jobID string, i int) {
	if ctx.Err() != nil {
		return
	}
	d.mu.Lock()
	j := d.jobs[jobID]
	h := j.Hosts[i]
	oldFP, newFP, newAuth := j.OldKey.Fingerprint, j.NewFingerprint, j.NewAuthorizedLine
	dh := d.hostByID(h.HostID)
	d.mu.Unlock()

	s := &demoStep{d: d, jobID: jobID, i: i}
	if h.Error != "" {
		s.keep(nil)
	}
	if dh == nil {
		s.stop(ctx, fmt.Errorf("host %q is no longer in the inventory", h.HostID))
		return
	}
	if _, err := d.dial(ctx, dh); err != nil {
		s.stop(ctx, err)
		return
	}
	if err := pause(ctx, 250, 600); err != nil {
		s.stop(ctx, err)
		return
	}

	d.mu.Lock()
	_, hasOld := dh.authorized[oldFP]
	_, hasNew := dh.authorized[newFP]
	d.mu.Unlock()
	if !hasOld && !hasNew {
		if touched(s.state()) {
			s.keep(errors.New("neither the old nor the new key is in ~/.ssh/authorized_keys any more"))
		} else {
			s.set(rotation.HostUnsupported, errors.New("old key not found in ~/.ssh/authorized_keys (is a custom AuthorizedKeysFile in use?)"))
		}
		return
	}

	if h.BackupPath == "" {
		if err := pause(ctx, 300, 700); err != nil {
			s.stop(ctx, err)
			return
		}
		s.update(func(h *rotation.HostJob) {
			h.BackupPath = ".ssh/authorized_keys.rossh-" + appdata.Timestamp(time.Now())
			if !touched(h.State) {
				h.State = rotation.HostBackedUp
			}
		})
	}

	if !hasNew {
		if err := pause(ctx, 400, 900); err != nil {
			s.stop(ctx, err)
			return
		}
		d.mu.Lock()
		newLine := withOptions(dh.options, newAuth)
		oldLine := dh.authorized[oldFP]
		dh.authorized[newFP] = newLine
		index := dh.lineIndex
		d.mu.Unlock()
		s.update(func(h *rotation.HostJob) {
			h.OldLines = []string{oldLine}
			h.OldLineIndex = index
			h.NewLine = newLine
			h.State = rotation.HostNewAdded
		})
	}

	// Verify with a fresh connection that offers only the new key.
	if err := pause(ctx, 700, 1400); err != nil {
		s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", err))
		return
	}
	s.set(rotation.HostVerified, nil)

	if err := pause(ctx, 300, 700); err != nil {
		s.keep(fmt.Errorf("interrupted (%w); resume the job to continue", err))
		return
	}
	d.mu.Lock()
	failRemoval := dh.failRemovalOnce
	dh.failRemovalOnce = false
	d.mu.Unlock()
	if failRemoval {
		s.set(rotation.HostPartial, errors.New("remove the old key: write ~/.ssh/authorized_keys: no space left on device"))
		return
	}
	d.mu.Lock()
	if line, ok := dh.authorized[oldFP]; ok {
		delete(dh.authorized, oldFP)
		d.mu.Unlock()
		s.update(func(h *rotation.HostJob) {
			h.OldLines = []string{line}
			h.OldLineIndex = dh.lineIndex
		})
	} else {
		d.mu.Unlock()
	}

	// The final verification runs even if the job is being cancelled.
	_ = pause(context.Background(), 600, 1200)
	s.set(rotation.HostDone, nil)
}

// ---- after the rotation ----

func (d *demoBackend) finalizeJob(ctx context.Context, jobID string, force bool) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	if !j.IsRotate() {
		d.mu.Unlock()
		return fmt.Errorf("finish job %s: %w", j.ID, rotation.ErrNotApplicable)
	}
	if j.State != rotation.JobAwaitingFinalize {
		d.mu.Unlock()
		return fmt.Errorf("job %s is %s and cannot be finished", j.ID, j.State)
	}
	var notDone []string
	var notDoneIDs []string
	for _, h := range j.Hosts {
		switch h.State {
		case rotation.HostDone, rotation.HostUnsupported, rotation.HostRolledBack:
		default:
			notDone = append(notDone, h.Alias)
			notDoneIDs = append(notDoneIDs, h.HostID)
		}
	}
	accNames, accIDs := demoUnfinishedAccounts(j)
	d.mu.Unlock()
	if len(notDone)+len(accNames) > 0 && !force {
		reason := errDemoNotAllHostsDone
		if len(accNames) > 0 {
			reason = errDemoNotAllTargetsDone
		}
		return fmt.Errorf("%w: %s", reason, strings.Join(append(notDone, accNames...), ", "))
	}

	if err := pause(ctx, 900, 1600); err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	ts := appdata.Timestamp(now)
	staged := d.staged[jobID]
	oldPath := j.OldKey.PrivatePath
	ki := d.keyIndexLocked(oldPath)
	if ki < 0 {
		return fmt.Errorf("read the key to rotate: open %s: no such file or directory", oldPath)
	}
	old := d.keys[ki]

	live, renamed := oldPath, false
	base := filepath.Base(oldPath)
	if j.NewType != j.OldKey.Type && (base == "id_rsa" || base == "id_ecdsa" || base == "id_dsa") {
		live = filepath.Join(filepath.Dir(oldPath), "id_"+string(j.NewType))
		if d.keyIndexLocked(live) >= 0 {
			live = filepath.Join(filepath.Dir(oldPath), "id_"+string(j.NewType)+"_rossh_"+now.UTC().Format("20060102"))
			renamed = true
		}
	}

	rec := &rotation.FinalizeRecord{
		ArchiveDir:      filepath.Join(d.sshDir, "rossh-archive", ts),
		LivePrivatePath: live,
		AgentUpdated:    true,
		Forced:          len(notDoneIDs)+len(accIDs) > 0,
		ForcedHosts:     notDoneIDs,
		ForcedAccounts:  accIDs,
	}
	final := &demoFinal{archived: old, identities: map[string][]string{}, manualIdentity: map[string]string{}}

	if live != oldPath {
		displayLive := "~/.ssh/" + filepath.Base(live)
		cfgPath := filepath.Join(d.sshDir, "config")
		for _, h := range j.Hosts {
			if h.State != rotation.HostDone {
				continue
			}
			dh := d.hostByID(h.HostID)
			if dh == nil || dh.manual != nil {
				continue
			}
			if !renamed {
				continue // OpenSSH finds the default name on its own
			}
			final.identities[dh.host.ID] = slices.Clone(dh.host.Config.IdentityFiles)
			if dh.explicitID {
				rec.ConfigEdits = append(rec.ConfigEdits,
					sshconfig.Edit{File: cfgPath, Line: dh.configLine + 3, Kind: sshconfig.EditInsertAfter, Text: "    IdentityFile " + displayLive},
					sshconfig.Edit{File: cfgPath, Line: dh.configLine + 3, Kind: sshconfig.EditDelete, Text: "    IdentityFile ~/.ssh/" + base},
				)
			} else {
				rec.ConfigEdits = append(rec.ConfigEdits,
					sshconfig.Edit{File: cfgPath, Line: dh.configLine, Kind: sshconfig.EditInsertAfter, Text: "    IdentityFile " + displayLive})
			}
			dh.host.Config.IdentityFiles = []string{live}
		}
		if len(rec.ConfigEdits) > 0 {
			rec.ConfigBackups = map[string]string{cfgPath: cfgPath + ".rossh-" + ts}
		}
		// Manual hosts that named the old key follow it.
		for _, dh := range d.hosts {
			if dh.manual != nil && dh.manual.IdentityFile != "" && filepath.Clean(d.expandHome(dh.manual.IdentityFile)) == oldPath {
				final.manualIdentity[dh.manual.ID] = dh.manual.IdentityFile
				final.identities[dh.host.ID] = slices.Clone(dh.host.Config.IdentityFiles)
				dh.manual.IdentityFile = live
				dh.host.Config.IdentityFiles = []string{live}
			}
		}
	}

	// Archive the old key and move the staged key into place.
	d.keys = slices.Delete(d.keys, ki, ki+1)
	newKey := staged
	newKey.PrivatePath, newKey.PublicPath, newKey.ModTime = live, live+".pub", now
	if i := d.keyIndexLocked(live); i >= 0 {
		d.keys = slices.Delete(d.keys, i, i+1)
	}
	d.keys = append(d.keys, newKey)
	d.sortKeysLocked()
	delete(d.unlocked, oldPath)
	d.unlocked[live] = true

	d.finals[jobID] = final
	j.Finalize = rec
	j.State = rotation.JobFinalized
	d.emitJobLocked(j)
	return nil
}

func (d *demoBackend) rollbackHost(ctx context.Context, jobID, hostID string) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	i := slices.IndexFunc(j.Hosts, func(h rotation.HostJob) bool { return h.HostID == hostID })
	switch {
	case j.IsRemove():
		d.mu.Unlock()
		return d.rollbackRemove(ctx, j, i, hostID)
	case j.IsGrant():
		d.mu.Unlock()
		return d.rollbackGrant(ctx, j, i, hostID)
	}
	err = func() error {
		switch {
		case j.State != rotation.JobAwaitingFinalize && j.State != rotation.JobFinalized:
			return fmt.Errorf("job %s is %s; its hosts cannot be rolled back", j.ID, j.State)
		case i < 0:
			return fmt.Errorf("host %q is not part of job %s", hostID, j.ID)
		case j.Hosts[i].State == rotation.HostRolledBack:
			return fmt.Errorf("%s is already rolled back", j.Hosts[i].Alias)
		case j.Hosts[i].State == rotation.HostUnsupported:
			return fmt.Errorf("%s was never modified, so there is nothing to roll back", j.Hosts[i].Alias)
		case !touched(j.Hosts[i].State):
			return fmt.Errorf("the new key was never added to %s, so there is nothing to roll back", j.Hosts[i].Alias)
		case j.State == rotation.JobFinalized && j.Finalize != nil && j.Finalize.ArchiveDir == "":
			return errors.New("the archived old key was deleted, so hosts can no longer be rolled back")
		}
		return nil
	}()
	var dh *demoHost
	if err == nil {
		if dh = d.hostByID(hostID); dh == nil {
			err = fmt.Errorf("host %q is no longer in the inventory", hostID)
		}
	}
	d.mu.Unlock()
	if err != nil {
		return err
	}

	if _, err := d.dial(ctx, dh); err != nil {
		return err
	}
	if err := pause(ctx, 600, 1200); err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.rollbackLocked(j, i, dh, j.State == rotation.JobFinalized)
	d.emitJobLocked(j)
	return nil
}

// rollbackLocked puts the old line back on host i and, before
// finalisation, removes the new one.
func (d *demoBackend) rollbackLocked(j *rotation.Job, i int, dh *demoHost, keepNew bool) {
	h := &j.Hosts[i]
	if dh != nil {
		if _, ok := dh.authorized[j.OldKey.Fingerprint]; !ok && len(h.OldLines) > 0 {
			dh.authorized[j.OldKey.Fingerprint] = h.OldLines[0]
		}
		if !keepNew {
			delete(dh.authorized, j.NewFingerprint)
		}
	}
	h.State = rotation.HostRolledBack
	h.Error = ""
	h.UpdatedAt = time.Now().UTC()
}

func (d *demoBackend) revertJob(ctx context.Context, jobID string) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	switch {
	case j.IsRemove():
		d.mu.Unlock()
		return d.revertRemove(ctx, j)
	case j.IsGrant():
		d.mu.Unlock()
		return d.revertGrant(ctx, j)
	}
	switch {
	case j.State != rotation.JobAwaitingFinalize && j.State != rotation.JobFinalized:
		err = fmt.Errorf("job %s is %s and cannot be reverted", j.ID, j.State)
	case j.State == rotation.JobFinalized && (j.Finalize == nil || j.Finalize.ArchiveDir == ""):
		err = errors.New("the archived old key was deleted, so the job can no longer be reverted")
	case j.State == rotation.JobFinalized:
		for _, o := range d.jobs {
			if o.ID != j.ID && (o.State == rotation.JobRunning || o.State == rotation.JobAwaitingFinalize) && o.OldKey.PrivatePath == j.Finalize.LivePrivatePath {
				err = fmt.Errorf("job %s is rotating %s; finish or revert it first", o.ID, o.OldKey.PrivatePath)
			}
		}
	}
	d.mu.Unlock()
	if err != nil {
		return err
	}

	for i := range j.Hosts {
		d.mu.Lock()
		state := j.Hosts[i].State
		dh := d.hostByID(j.Hosts[i].HostID)
		d.mu.Unlock()
		if state == rotation.HostUnsupported || state == rotation.HostRolledBack {
			continue
		}
		if err := pause(ctx, 500, 1000); err != nil {
			return err
		}
		d.mu.Lock()
		d.rollbackLocked(j, i, dh, false)
		d.emitJobLocked(j)
		d.mu.Unlock()
	}
	for i := range j.Accounts {
		d.mu.Lock()
		needs := j.Accounts[i].NeedsRevert()
		d.mu.Unlock()
		if !needs {
			continue
		}
		if err := d.rollbackDemoAccount(ctx, jobID, i, false); err != nil {
			return fmt.Errorf("the job was not reverted, because some accounts could not be rolled back; retry when they can be reached: %w", err)
		}
	}
	if err := pause(ctx, 400, 800); err != nil {
		return err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if j.State == rotation.JobFinalized {
		final := d.finals[jobID]
		if i := d.keyIndexLocked(j.Finalize.LivePrivatePath); i >= 0 {
			d.keys = slices.Delete(d.keys, i, i+1)
		}
		if final != nil {
			if i := d.keyIndexLocked(final.archived.PrivatePath); i >= 0 {
				d.keys = slices.Delete(d.keys, i, i+1)
			}
			d.keys = append(d.keys, final.archived)
			d.sortKeysLocked()
			for id, files := range final.identities {
				if dh := d.hostByID(id); dh != nil {
					dh.host.Config.IdentityFiles = files
				}
			}
			for id, file := range final.manualIdentity {
				for _, dh := range d.hosts {
					if dh.manual != nil && dh.manual.ID == id {
						dh.manual.IdentityFile = file
					}
				}
			}
		}
	}
	delete(d.unlocked, j.StagedPath)
	j.State = rotation.JobReverted
	d.emitJobLocked(j)
	return nil
}

func (d *demoBackend) cleanupBackups(ctx context.Context, jobID string) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	var idx []int
	for i, h := range j.Hosts {
		if h.BackupPath != "" {
			idx = append(idx, i)
		}
	}
	running := j.State == rotation.JobRunning
	d.mu.Unlock()
	if running {
		return fmt.Errorf("job %s is still running", jobID)
	}
	if len(idx) == 0 {
		return errors.New("this job has no backups left to clean up")
	}
	for _, i := range idx {
		if err := pause(ctx, 300, 700); err != nil {
			return err
		}
		d.mu.Lock()
		j.Hosts[i].BackupPath = ""
		j.Hosts[i].UpdatedAt = time.Now().UTC()
		d.emitJobLocked(j)
		d.mu.Unlock()
	}
	return nil
}

func (d *demoBackend) deleteArchivedKey(jobID string) error {
	d.mu.Lock()
	j, err := d.acquireLocked(jobID)
	if err != nil {
		d.mu.Unlock()
		return err
	}
	defer d.untrack(jobID)
	if !j.IsRotate() {
		d.mu.Unlock()
		return fmt.Errorf("delete the archived key of job %s: %w", j.ID, rotation.ErrNotApplicable)
	}
	if j.State != rotation.JobFinalized || j.Finalize == nil || j.Finalize.ArchiveDir == "" {
		d.mu.Unlock()
		return errors.New("this job has no archived key to delete")
	}
	d.mu.Unlock()

	_ = pause(context.Background(), 400, 800)

	d.mu.Lock()
	defer d.mu.Unlock()
	// An empty ArchiveDir records that no archived key remains.
	j.Finalize.ArchiveDir = ""
	d.emitJobLocked(j)
	return nil
}

// ---- history ----

func (d *demoBackend) sortedJobsLocked() []*rotation.Job {
	out := make([]*rotation.Job, 0, len(d.jobs))
	for _, j := range d.jobs {
		out = append(out, j.Clone())
	}
	sort.SliceStable(out, func(a, b int) bool {
		if !out[a].CreatedAt.Equal(out[b].CreatedAt) {
			return out[a].CreatedAt.After(out[b].CreatedAt)
		}
		return out[a].ID > out[b].ID
	})
	return out
}

func (d *demoBackend) listJobs() ([]*rotation.Job, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sortedJobsLocked(), nil
}

func (d *demoBackend) resumableJobs() ([]*rotation.Job, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.active.resumable(d.sortedJobsLocked()), nil
}

// ---- notes and config file ----

func (d *demoBackend) listHostNotes() (map[string]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]string, len(d.notes))
	for id, n := range d.notes {
		out[id] = n
	}
	return out, nil
}

func (d *demoBackend) setHostNote(hostID, note string) error {
	if strings.TrimSpace(hostID) == "" {
		return errors.New("host note: no host given")
	}
	note, err := inventory.NormalizeNote(note)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if note == "" {
		delete(d.notes, hostID)
	} else {
		d.notes[hostID] = note
	}
	return nil
}

func (d *demoBackend) configLocations() (map[string]ConfigLocation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]ConfigLocation{}
	for _, dh := range d.hosts {
		if dh.manual == nil && dh.configFile != "" {
			out[dh.host.ID] = ConfigLocation{File: dh.configFile, Line: dh.configLine}
		}
	}
	return out, nil
}

// openHostInEditor does nothing: the demo files do not exist.
func (d *demoBackend) openHostInEditor(hostID string) error {
	if !strings.HasPrefix(hostID, configIDPrefix) {
		return errors.New("only hosts from ~/.ssh/config can be opened in an editor")
	}
	return nil
}

// reloadConfig does nothing: the demo config lives in memory.
func (d *demoBackend) reloadConfig() error { return nil }
