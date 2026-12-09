// Package cli is rossh's command line. The same binary runs the desktop app
// when started without a subcommand; with one, main hands over to Main, which
// runs headless on the same core as the app (package core) and exits.
//
// Output. Results go to stdout: a table or summary for people, or, with
// --json, exactly one JSON document per command. Progress, notices and
// errors go to stderr; questions (confirmations, passphrases, unknown host
// keys) go to the terminal. Without a terminal every question fails unless
// the flag or environment variable that answers it is set.
//
// JSON documents. Field names are camelCase and match the app's own JSON;
// every document is an object:
//
//	hosts        {"hosts": [inventory.Host]}
//	keys         {"keys": [keys.LocalKey]}
//	probe        {"keys": [...], "hosts": [probe.HostResult]} (probe.Matrix)
//	audit        core.AuditReport
//	health       {"findings": [health.Finding], "reminderDays": N, "canFixPermissions": bool}
//	rotate       {"job": rotation.Job}, or with --dry-run {"preview": rotation.Preview}
//	finish, rollback, revert, remove, revoke, job
//	             {"job": rotation.Job}
//	grant        {"job": rotation.Job}, or with --dry-run {"preview": rotation.GrantPreview}
//	jobs         {"jobs": [rotation.Job]}
//	git list, cloud list
//	             {"accounts": [{"account", "token", "sshEndpoint", "keys", "error", "discovery"}]}
//	git sync     {"job": rotation.Job, "replacements": [gitprov.Replacement]}
//	cloud sync   {"job": rotation.Job, "replacements": [cloud.Replacement]}
//	open         {"command": ["ssh", ...], "display": "...", "launched": bool, "terminal": "..."}
//
// A command that fails before it has a result prints {"error": "..."}.
//
// Exit codes: 0 success, 1 error, 2 partial (some hosts or accounts did
// not end Done; for a grant, "already present" counts as done), 3 the user
// declined a confirmation.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/rotation"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitError    = 1
	ExitPartial  = 2
	ExitDeclined = 3
)

// Environment variables.
const (
	// PassphraseEnv holds the passphrase of the key being rotated (or of
	// the old key of the job being worked on). It never applies to other
	// keys and is never used for a new key.
	PassphraseEnv = "ROSSH_PASSPHRASE"
	demoEnv       = "ROSSH_DEMO"
)

// errDeclined is returned when the user answers no to a confirmation.
var errDeclined = errors.New("cancelled")

// errPartial marks a command whose result is complete but not every host
// or account ended Done; the result has been printed.
var errPartial = errors.New("not every host or account is done")

// command is one subcommand.
type command struct {
	name    string
	usage   string
	summary string
	run     func(e *env, args []string) error
}

// commands lists the subcommands in help order.
var commands []command

func init() {
	commands = []command{
		{"hosts", "hosts [--json]", "List the hosts from ~/.ssh/config, rossh and cloud accounts.", runHosts},
		{"keys", "keys [--json]", "List the local private keys in ~/.ssh.", runKeys},
		{"probe", "probe [--hosts a,b] [--json]", "Log in to the hosts and read their authorized_keys.", runProbe},
		{"audit", "audit [--hosts a,b] [--unknown] [--json]", "Probe the hosts and list every key that can log in, grouped by key.", runAudit},
		{"health", "health [--json]", "Check the local keys for weak types, missing passphrases, age and permissions.", runHealth},
		{"rotate", "rotate --key PATH [--hosts a,b] [--accounts a,b|none] [--type ed25519|rsa|ecdsa] [--bits N] [--dry-run] [--reason TEXT] [--new-passphrase-stdin]", "Rotate a key on its hosts and accounts (all that hold it, unless --hosts or --accounts).", runRotate},
		{"finish", "finish JOB [--force]", "Finish a rotation: replace the local key with the new one.", runFinish},
		{"rollback", "rollback JOB [--host H] [--account A]", "Undo a job on one host or account, or on every host and account of the job (a grant: remove the added lines).", runRollback},
		{"revert", "revert JOB", "Undo a whole job: every host and, if finished, the local key.", runRevert},
		{"remove", "remove --fingerprint FP --hosts a,b", "Remove a key from the authorized_keys of the given hosts.", runRemove},
		{"revoke", "revoke --fingerprint FP [--hosts a,b]", "Remove a key from every host that trusts it (or the given hosts).", runRevoke},
		{"grant", "grant --key FILE|- | --github LOGIN [--pick N] --hosts a,b [--expires YYYY-MM-DD] [--from LIST] [--label TEXT] [--comment TEXT] [--dry-run]", "Give someone access: add their public key(s) to the given hosts.", runGrant},
		{"git", "git list | git sync JOB [--account ID]", "List Git hosting accounts, or replace a rotated key on them.", runGit},
		{"cloud", "cloud list [--discover] | cloud sync JOB [--account ID]", "List cloud accounts, or replace a rotated key in their key lists.", runCloud},
		{"jobs", "jobs [--json]", "List the jobs, newest first.", runJobs},
		{"job", "job JOB [--json]", "Show one job.", runJob},
		{"open", "open HOST [--print]", "Open an ssh session to a host in the terminal (or print the command).", runOpen},
		{"help", "help [COMMAND]", "Show help.", runHelp},
	}
}

// globalFlags are accepted before the subcommand and by every subcommand.
var globalFlags = map[string]bool{
	"yes": true, "accept-new-hosts": true, "json": true, "timeout": true, "workers": true,
}

// IsCommand reports whether args (os.Args without the program name) ask for
// the command line rather than the desktop app: the first argument is a
// word (a subcommand, or a mistyped one, which then gets an error instead of
// opening a window), asks for help, or is a global flag. No arguments, or
// other flags such as those the OS passes to GUI apps (macOS -psn_...),
// start the app.
func IsCommand(args []string) bool {
	if len(args) == 0 || args[0] == "" {
		return false
	}
	a := args[0]
	switch a {
	case "-h", "-help", "--help":
		return true
	}
	if strings.HasPrefix(a, "-") {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		return globalFlags[name]
	}
	return true
}

func lookup(name string) (command, bool) {
	for _, c := range commands {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

// options are the global flags.
type options struct {
	yes            bool
	acceptNewHosts bool
	json           bool
	timeout        time.Duration
	workers        int
}

func (o *options) register(fs *flag.FlagSet) {
	fs.BoolVar(&o.yes, "yes", o.yes, "answer yes to confirmations (never to unknown host keys)")
	fs.BoolVar(&o.acceptNewHosts, "accept-new-hosts", o.acceptNewHosts, "trust and record the host keys of hosts not in known_hosts")
	fs.BoolVar(&o.json, "json", o.json, "print one JSON document on stdout")
	fs.DurationVar(&o.timeout, "timeout", o.timeout, "bound each network step and remote operation per host, e.g. 30s (default 20s)")
	fs.IntVar(&o.workers, "workers", o.workers, "hosts worked on at once (default 8)")
}

// env is what a running command works with.
type env struct {
	ctx    context.Context
	opts   options
	stdout io.Writer
	stderr io.Writer
	stdin  io.Reader
	tty    *tty
	core   *core.Core
	// rotated holds the paths of the key being rotated, the only keys
	// ROSSH_PASSPHRASE applies to.
	rotated map[string]bool
	// progress prints job changes.
	progress *progress
}

// Main runs the command line with args (os.Args without the program name)
// and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, os.Stdin, os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	e := &env{ctx: ctx, stdout: stdout, stderr: stderr, stdin: stdin, rotated: map[string]bool{}}

	// Global flags before the subcommand.
	gfs := flag.NewFlagSet("rossh", flag.ContinueOnError)
	gfs.SetOutput(io.Discard)
	e.opts.register(gfs)
	help := gfs.Bool("help", false, "")
	gfs.BoolVar(help, "h", false, "")
	if err := gfs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "rossh: %v\n\n", err)
		printUsage(stderr)
		return ExitError
	}
	rest := gfs.Args()
	if *help || len(rest) == 0 {
		printUsage(stdout)
		return ExitOK
	}
	cmd, ok := lookup(rest[0])
	if !ok {
		fmt.Fprintf(stderr, "rossh: unknown command %q; run rossh --help for the list\n", rest[0])
		return ExitError
	}

	err := cmd.run(e, rest[1:])
	if e.tty != nil {
		e.tty.close()
	}
	return e.finish(err)
}

// finish reports err and returns the exit code for it.
func (e *env) finish(err error) int {
	var ue usageError
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.Is(err, errPartial):
		return ExitPartial
	case errors.As(err, &ue):
		fmt.Fprintf(e.stderr, "rossh: %v\n", ue.err)
		if ue.cmd.name != "" {
			fmt.Fprintf(e.stderr, "usage: rossh %s\n", ue.cmd.usage)
		}
		e.jsonError(ue.err)
		return ExitError
	case errors.Is(err, errDeclined):
		fmt.Fprintln(e.stderr, "rossh: cancelled")
		e.jsonError(err)
		return ExitDeclined
	}
	if errors.Is(err, context.Canceled) && e.ctx.Err() != nil {
		err = fmt.Errorf("interrupted: %w", err)
	}
	fmt.Fprintf(e.stderr, "rossh: %v\n", err)
	e.jsonError(err)
	return ExitError
}

// jsonError prints err as the command's JSON document.
func (e *env) jsonError(err error) {
	if e.opts.json {
		e.printJSON(map[string]string{"error": err.Error()})
	}
}

// usageError is a mistake in the command line.
type usageError struct {
	cmd command
	err error
}

func (u usageError) Error() string { return u.err.Error() }

func usagef(cmd command, format string, a ...any) error {
	return usageError{cmd: cmd, err: fmt.Errorf(format, a...)}
}

// flags returns a flag set for cmd with the global flags registered.
func (e *env) flags(cmd command) *flag.FlagSet {
	fs := flag.NewFlagSet("rossh "+cmd.name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	e.opts.register(fs)
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "usage: rossh %s\n\n%s\n\nflags:\n", cmd.usage, cmd.summary)
		fs.PrintDefaults()
	}
	return fs
}

// parse parses args with fs, allowing flags after positional arguments
// (rossh finish JOB --force), and returns the positional arguments.
func parse(cmd command, fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{cmd: cmd, err: err}
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// startCore builds the core shared with the app. It refuses demo mode,
// which only the app supports.
func (e *env) startCore() error {
	if m := strings.TrimSpace(os.Getenv(demoEnv)); m != "" && m != "0" && !strings.EqualFold(m, "false") {
		return fmt.Errorf("demo mode (%s) is only available in the app; unset it to use the command line", demoEnv)
	}
	if e.opts.workers < 0 {
		return errors.New("--workers must not be negative")
	}
	if e.opts.timeout < 0 {
		return errors.New("--timeout must not be negative")
	}
	c, err := newCore(e)
	if err != nil {
		return err
	}
	c.Workers = e.opts.workers
	c.Timeout = e.opts.timeout
	e.progress = newProgress(e.stderr)
	c.OnEvent = e.progress.event
	e.core = c
	return nil
}

// newCore builds the core a command runs on: the user's real ~/.ssh and
// data directory. Tests replace it with one on temporary directories.
var newCore = func(e *env) (*core.Core, error) {
	return core.New(e.passphrase, e.hostKey)
}

// printJSON writes v as the command's JSON document.
func (e *env) printJSON(v any) {
	enc := json.NewEncoder(e.stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// say prints a human message to stderr (progress, notices).
func (e *env) say(format string, a ...any) {
	fmt.Fprintf(e.stderr, format+"\n", a...)
}

// out prints human output to stdout.
func (e *env) out(format string, a ...any) {
	fmt.Fprintf(e.stdout, format+"\n", a...)
}

// jobResult prints a job and returns errPartial if the job did not end
// fully done.
func (e *env) jobResult(job *rotation.Job) error {
	if e.opts.json {
		e.printJSON(map[string]any{"job": job})
	} else {
		printJob(e.stdout, job)
	}
	if !jobDone(job) {
		return errPartial
	}
	return nil
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `rossh rotates SSH keys across your servers without locking you out.

Run without a command to open the app. Commands:

`)
	for _, c := range commands {
		fmt.Fprintf(w, "  rossh %s\n      %s\n", c.usage, c.summary)
	}
	fmt.Fprint(w, `
Global flags (before or after the command):
  --yes                answer yes to confirmations; never trusts unknown host keys
  --accept-new-hosts   trust and record the host keys of hosts not in known_hosts
                       (a changed host key always stops, whatever the flags)
  --json               print one JSON document on stdout (field names as in the app)
  --timeout DURATION   bound each network step and remote operation per host (default 20s)
  --workers N          hosts worked on at once (default 8)

Questions go to the terminal. Without one, a confirmation needs --yes, an
unknown host key needs --accept-new-hosts, and an encrypted key needs
ssh-agent or ROSSH_PASSPHRASE. ROSSH_PASSPHRASE applies only to the key being
rotated (or the old key of the job). New keys are unencrypted unless
--new-passphrase-stdin is given; their passphrase is never read from the
environment.

Hosts are named by alias or by ID (as listed by "rossh hosts"). Jobs are
named by ID (as listed by "rossh jobs").

Exit codes: 0 success, 1 error, 2 partial (some hosts or accounts not done),
3 declined.
`)
}

func runHelp(e *env, args []string) error {
	if len(args) == 0 {
		printUsage(e.stdout)
		return nil
	}
	cmd, ok := lookup(args[0])
	if !ok || cmd.name == "help" {
		printUsage(e.stdout)
		return nil
	}
	// Every command parses its flags first; -h prints its usage.
	he := *e
	he.stderr = e.stdout
	return cmd.run(&he, []string{"-h"})
}
