// Package core wires the rossh engines and stores together for the user's
// real ~/.ssh, data directory and hosts. The desktop app (package app) and
// the command line (package cli) both run on it, so they share one
// implementation of every operation; they differ only in how they ask the
// user questions (passphrases, unknown host keys) and report progress.
//
// ssh_config is read again for every operation, so edits made while rossh
// runs are picked up. Each operation builds its own inventory, dialer and
// engine from that snapshot; the keyring (with its cached passphrases), the
// host key verifier, the job store and the cross-process locks are shared.
package core

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/health"
	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/secrets"
	"github.com/idsulik/rossh/internal/settings"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// Core holds what every operation on the user's machine shares.
type Core struct {
	SSHDir     string
	Keyring    *keys.Keyring
	Verifier   *hostkeys.Verifier
	Manual     *inventory.ManualStore
	Notes      *inventory.NoteStore
	Store      *rotation.Store
	Settings   *settings.Store
	Accounts   *accounts.Store
	Secrets    *secrets.Manager
	CloudHosts *inventory.CloudStore
	// Removals records the keys removed from Git hosting accounts.
	Removals *accounts.RemovalLog
	// Locks are the cross-process file locks shared with other rossh
	// processes; nil disables them (tests).
	Locks *appdata.Locks
	// OnEvent receives every persisted job change of the engines built by
	// Engine. Several engines may run at once; it must be safe for that.
	OnEvent func(rotation.Event)

	// Workers bounds how many hosts are probed or changed at once (the
	// package defaults if not positive). Timeout bounds each network step
	// of a login and each remote operation on a host (the defaults if
	// zero).
	Workers int
	Timeout time.Duration

	// GitHTTP is the HTTP client for Git provider APIs (nil: a default
	// client). GitVerifier, if set, replaces the SSH verification of new
	// keys on Git accounts. CloudHTTP is the HTTP client for cloud
	// provider APIs (nil: a default client). Tests set them.
	GitHTTP     *http.Client
	GitVerifier gitprov.Verifier
	CloudHTTP   *http.Client
	// GitHubBase is where GitHub users' public keys are fetched from for a
	// grant (gitprov.GitHubBase if empty). Tests point it at a local
	// server.
	GitHubBase string
}

// New returns a Core for the user's ~/.ssh and rossh data directory. ask
// asks for key passphrases and prompt about unknown host keys.
func New(ask keys.PassphraseFunc, prompt hostkeys.PromptFunc) (*Core, error) {
	sshDir, err := appdata.SSHDir()
	if err != nil {
		return nil, err
	}
	dataDir, err := appdata.DataDir()
	if err != nil {
		return nil, err
	}
	return &Core{
		SSHDir:  sshDir,
		Keyring: keys.NewKeyring(ask),
		Verifier: &hostkeys.Verifier{
			Files:       []string{filepath.Join(sshDir, "known_hosts")},
			GlobalFiles: GlobalKnownHostsFiles(),
			Prompt:      prompt,
		},
		Manual:     &inventory.ManualStore{Path: filepath.Join(dataDir, "hosts.json")},
		Notes:      &inventory.NoteStore{Path: filepath.Join(dataDir, "notes.json")},
		Store:      &rotation.Store{Dir: filepath.Join(dataDir, "jobs")},
		Settings:   &settings.Store{Path: filepath.Join(dataDir, "settings.json")},
		Accounts:   &accounts.Store{Path: filepath.Join(dataDir, "accounts.json")},
		Secrets:    secrets.NewManager(secrets.System{}),
		CloudHosts: &inventory.CloudStore{Path: filepath.Join(dataDir, "cloud-hosts.json")},
		Removals:   &accounts.RemovalLog{Path: filepath.Join(dataDir, "key-removals.json")},
		Locks:      appdata.NewLocks(dataDir),
	}, nil
}

// GlobalKnownHostsFiles returns OpenSSH's default GlobalKnownHostsFile list.
func GlobalKnownHostsFiles() []string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return []string{filepath.Join(base, "ssh", "ssh_known_hosts")}
	}
	return []string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"}
}

// ConfigPath is the user's ssh_config.
func (c *Core) ConfigPath() string { return filepath.Join(c.SSHDir, "config") }

// Inventory returns the inventory with ssh_config as it is now.
func (c *Core) Inventory() (*inventory.Inventory, error) {
	cfg, err := sshconfig.Load(c.ConfigPath())
	if err != nil {
		return nil, err
	}
	return &inventory.Inventory{Config: cfg, Manual: c.Manual, Cloud: c.CloudHosts, Accounts: c.Accounts}, nil
}

// Dialer returns a dialer that resolves hosts through inv.
func (c *Core) Dialer(inv *inventory.Inventory) *sshclient.Dialer {
	return &sshclient.Dialer{Keyring: c.Keyring, HostKeys: c.Verifier, Resolver: inv, Timeout: c.Timeout}
}

// Engine returns a rotation engine on inv.
func (c *Core) Engine(inv *inventory.Inventory) *rotation.Engine {
	workers := c.Workers
	if workers <= 0 {
		workers = rotation.DefaultWorkers
	}
	var accs rotation.AccountBackend
	if c.Accounts != nil {
		accs = c.AccountBackend()
	}
	return &rotation.Engine{
		Accounts:    accs,
		Store:       c.Store,
		Connector:   &rotation.SSHConnector{Inventory: inv, Dialer: c.Dialer(inv)},
		Keyring:     c.Keyring,
		Hosts:       inv.Hosts,
		Workers:     workers,
		OnEvent:     c.OnEvent,
		HostTimeout: c.Timeout,
		Locks:       c.Locks,

		SSHDir:        c.SSHDir,
		SSHConfigPath: c.ConfigPath(),
		Manual:        c.Manual,
		Agent:         DialAgent,
	}
}

// recordEngine returns an engine that can only record outcomes in jobs.
func (c *Core) recordEngine() *rotation.Engine {
	return &rotation.Engine{Store: c.Store, OnEvent: c.OnEvent, Locks: c.Locks}
}

// DialAgent connects to the ssh-agent named by SSH_AUTH_SOCK (on Windows,
// falling back to the OpenSSH agent pipe).
func DialAgent() (agent.Agent, io.Closer, error) {
	ag, closer, err := sshclient.Agent("")
	if err != nil {
		return nil, nil, err
	}
	return ag, closer, nil
}

// ListKeys returns the local private keys in ~/.ssh, without the staged
// keys of unfinished rotations.
func (c *Core) ListKeys() ([]keys.LocalKey, error) {
	all, err := keys.Scan(c.SSHDir)
	if err != nil {
		return nil, err
	}
	out := all[:0]
	for _, k := range all {
		if !strings.HasSuffix(k.PrivatePath, rotation.StagedSuffix) {
			out = append(out, k)
		}
	}
	return out, nil
}

// ListHosts returns the inventory hosts.
func (c *Core) ListHosts() ([]inventory.Host, error) {
	inv, err := c.Inventory()
	if err != nil {
		return nil, err
	}
	return inv.Hosts()
}

// ProbeRun probes the hosts it was prepared for, calling onResult (if not
// nil) per host, and returns the matrix.
type ProbeRun func(ctx context.Context, onResult func(probe.HostResult)) probe.Matrix

// Probe prepares a probe of the inventory hosts that sel picks (every host
// if sel is nil) with at most workers connections at once (Workers, or the
// probe default, if not positive). Errors that prevent probing at all are
// returned here, before the run starts.
func (c *Core) Probe(workers int, sel func([]inventory.Host) ([]inventory.Host, error)) (ProbeRun, error) {
	local, err := c.ListKeys()
	if err != nil {
		return nil, err
	}
	inv, err := c.Inventory()
	if err != nil {
		return nil, err
	}
	hosts, err := inv.Hosts()
	if err != nil {
		return nil, err
	}
	if sel != nil {
		if hosts, err = sel(hosts); err != nil {
			return nil, err
		}
	}
	if workers <= 0 {
		workers = c.Workers
	}
	if workers <= 0 {
		workers = probe.DefaultWorkers
	}
	d := c.Dialer(inv)
	return func(ctx context.Context, onResult func(probe.HostResult)) probe.Matrix {
		return probe.Run(ctx, hosts, local, d, workers, onResult)
	}, nil
}

// KeyHealth checks the local keys; keys older than threshold count as old.
func (c *Core) KeyHealth(now time.Time, threshold time.Duration) ([]health.Finding, error) {
	ks, err := c.ListKeys()
	if err != nil {
		return nil, err
	}
	return health.Check(ks, c.SSHDir, now, threshold), nil
}

// FixPermissions tightens the modes KeyHealth reports and returns the paths
// it changed.
func (c *Core) FixPermissions() ([]string, error) {
	ks, err := c.ListKeys()
	if err != nil {
		return nil, err
	}
	fs := health.Check(ks, c.SSHDir, time.Now(), 0)
	return health.FixPermissions(c.SSHDir, PermissionKeyPaths(fs))
}

// PermissionKeyPaths returns the private keys with a permission finding.
func PermissionKeyPaths(fs []health.Finding) []string {
	var out []string
	for _, f := range fs {
		if f.Check == health.CheckKeyPermissions && f.KeyPath != "" {
			out = append(out, f.KeyPath)
		}
	}
	return out
}

// Preview predicts what a rotation would change from the probe matrix m,
// without changing anything or connecting to any host. It includes every
// configured account as a target (Preview.Accounts, see
// rotation.AccountPlan), from fresh listings of the accounts' keys; only
// those key lists are read, and without accounts nothing is contacted.
func (c *Core) Preview(ctx context.Context, req rotation.StartRequest, m probe.Matrix) (rotation.Preview, error) {
	inv, err := c.Inventory()
	if err != nil {
		return rotation.Preview{}, err
	}
	e := c.Engine(inv)
	p, err := e.Preview(ctx, req, m)
	if err != nil {
		return rotation.Preview{}, err
	}
	listings, err := e.ListAccounts(ctx)
	if err != nil {
		return rotation.Preview{}, err
	}
	p.AddAccounts(rotation.PlanAccounts(listings, p.OldFingerprint, req.AccountIDs, time.Now()), req.AccountIDs)
	return p, nil
}

// LockJob takes the cross-process lock of a job for an operation that is
// not an engine run (such as replacing keys on accounts), so that no other
// rossh process works on the job meanwhile. Without Locks it holds nothing.
func (c *Core) LockJob(ctx context.Context, jobID string) (unlock func(), err error) {
	if c.Locks == nil {
		return func() {}, nil
	}
	return c.Locks.Job(ctx, jobID)
}

// JobBusyElsewhere reports whether another rossh process works on a job
// right now.
func (c *Core) JobBusyElsewhere(jobID string) bool {
	return c.Locks != nil && c.Locks.JobBusy(jobID)
}
