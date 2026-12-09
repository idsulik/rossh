package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/rotation"
)

func runGrant(e *env, args []string) error {
	cmd, _ := lookup("grant")
	fs := e.flags(cmd)
	keyFile := fs.String("key", "", "file with the public key(s) to grant, or - for stdin")
	github := fs.String("github", "", "GitHub login whose public keys (https://github.com/LOGIN.keys) to grant")
	pick := fs.String("pick", "", "which of several keys to grant: N, N,M,... (as listed) or all")
	hostList := fs.String("hosts", "", "comma-separated hosts (aliases or IDs) to grant access to (required)")
	expires := fs.String("expires", "", "date the keys stop working, YYYY-MM-DD (servers older than OpenSSH 8.2 are skipped)")
	from := fs.String("from", "", "comma-separated host or address patterns the keys may log in from (from=)")
	label := fs.String("label", "", "who or what the access is for; recorded in the job only")
	comment := fs.String("comment", "", "comment for the added lines (default: the key's own, or LOGIN@github)")
	dryRun := fs.Bool("dry-run", false, "show the exact line each host would get, without changing anything")
	if err := noArgs(cmd, fs, args); err != nil {
		return err
	}
	switch {
	case (*keyFile == "") == (*github == ""):
		return usagef(cmd, "give either --key FILE (or - for stdin) or --github LOGIN")
	case strings.TrimSpace(*hostList) == "":
		return usagef(cmd, "--hosts is required")
	}
	if err := e.startCore(); err != nil {
		return err
	}

	var offered []rotation.GrantKey
	req := rotation.GrantRequest{Expires: strings.TrimSpace(*expires), From: *from, Label: *label}
	if *github != "" {
		login := strings.TrimSpace(*github)
		e.say("Fetching the public keys of GitHub user %s...", login)
		ks, err := e.core.GitHubKeys(e.ctx, login)
		if err != nil {
			return err
		}
		offered, req.Source, req.GitHubLogin = ks, rotation.GrantSourceGitHub, login
	} else {
		text, err := e.readKeyInput(*keyFile)
		if err != nil {
			return err
		}
		ks, err := rotation.ParseGrantKeys(text, "")
		if err != nil {
			return err
		}
		offered, req.Source = ks, rotation.GrantSourceFile
		if *keyFile == "-" {
			req.Source = rotation.GrantSourcePaste
		}
	}
	chosen, err := pickGrantKeys(offered, *pick)
	if err != nil {
		if !e.opts.json {
			printGrantKeys(e, offered)
		}
		return err
	}
	if *comment != "" {
		if err := rotation.ValidateGrantComment(strings.TrimSpace(*comment)); err != nil {
			return err
		}
	}
	for _, k := range chosen {
		c := k.Comment
		if *comment != "" {
			c = strings.TrimSpace(*comment)
		}
		req.Keys = append(req.Keys, rotation.GrantKeyInput{PublicKey: k.PublicKey, Comment: c})
	}
	// Check the keys and options before contacting any host.
	rec, err := rotation.NewGrantRecord(req, time.Now())
	if err != nil {
		return err
	}

	inv, err := e.core.Inventory()
	if err != nil {
		return err
	}
	all, err := inv.Hosts()
	if err != nil {
		return err
	}
	selected, err := resolveHosts(all, *hostList)
	if err != nil {
		return err
	}
	req.HostIDs = hostIDs(selected)

	if *dryRun {
		m, _, err := e.probeHosts(strings.Join(req.HostIDs, ","))
		if err != nil {
			return err
		}
		p, err := e.core.PreviewGrant(req, m)
		if err != nil {
			return err
		}
		p.ReadAt = time.Now().UTC()
		if e.opts.json {
			e.printJSON(map[string]any{"preview": p})
		} else {
			printGrantPreview(e, p)
		}
		return nil
	}

	q := fmt.Sprintf("Grant %d key(s) to %d host(s): %s?", len(rec.Keys), len(selected), aliases(selected))
	var lines []string
	for _, k := range rec.Keys {
		lines = append(lines, "  "+k.Line)
	}
	e.say("Each host gets these lines appended to ~/.ssh/authorized_keys (keys already there are not added again):\n%s", strings.Join(lines, "\n"))
	if err := e.confirm(q); err != nil {
		return err
	}
	job, err := e.core.Engine(inv).StartGrant(e.ctx, req)
	if job == nil {
		if err == nil {
			err = errors.New("the grant ended without a job")
		}
		return err
	}
	if err != nil {
		printJob(e.stderr, job)
		return err
	}
	return e.jobResult(job)
}

// readKeyInput reads the public key text from a file, or from stdin for
// "-", up to the size a grant accepts.
func (e *env) readKeyInput(name string) (string, error) {
	var r io.Reader
	if name == "-" {
		r = e.stdin
	} else {
		f, err := os.Open(name)
		if err != nil {
			return "", fmt.Errorf("read the key file: %w", err)
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, rotation.MaxGrantInput+1))
	if err != nil {
		return "", fmt.Errorf("read the key: %w", err)
	}
	return string(data), nil
}

// pickGrantKeys selects keys by --pick: "" (the only key), "all" (every
// key that may be granted) or 1-based numbers separated by commas.
func pickGrantKeys(ks []rotation.GrantKey, pick string) ([]rotation.GrantKey, error) {
	pick = strings.TrimSpace(pick)
	var out []rotation.GrantKey
	switch {
	case pick == "" && len(ks) == 1:
		out = ks
	case pick == "":
		return nil, fmt.Errorf("%d keys were found; choose with --pick N (several: --pick 1,3; every usable key: --pick all)", len(ks))
	case strings.EqualFold(pick, "all"):
		for _, k := range ks {
			if k.Problem == "" {
				out = append(out, k)
			}
		}
		if len(out) == 0 {
			return nil, errors.New("none of the keys can be granted")
		}
		return out, nil
	default:
		seen := map[int]bool{}
		for _, part := range strings.Split(pick, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(part))
			if err != nil || n < 1 || n > len(ks) {
				return nil, fmt.Errorf("--pick %q: give numbers from 1 to %d", part, len(ks))
			}
			if !seen[n] {
				seen[n] = true
				out = append(out, ks[n-1])
			}
		}
	}
	for _, k := range out {
		if k.Problem != "" {
			return nil, fmt.Errorf("key %s cannot be granted: %s", k.Fingerprint, k.Problem)
		}
	}
	return out, nil
}

func printGrantKeys(e *env, ks []rotation.GrantKey) {
	tw := table(e.stderr, "N\tTYPE\tFINGERPRINT\tCOMMENT\tNOTE")
	for i, k := range ks {
		t := k.Type
		if k.Bits > 0 && k.Type != "ed25519" {
			t += " " + strconv.Itoa(k.Bits)
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", i+1, t, k.Fingerprint, oneLine(k.Comment), oneLine(k.Problem))
	}
	tw.Flush()
}

func printGrantPreview(e *env, p rotation.GrantPreview) {
	e.out("Dry run: nothing was changed. Based on the state read at %s; a real grant reads every file again.", p.ReadAt.Local().Format(time.DateTime))
	for _, k := range p.Keys {
		e.out("Key %s (%s): %s", k.Fingerprint, k.Type, k.Line)
	}
	for _, h := range p.Hosts {
		e.out("")
		line := fmt.Sprintf("%s: %s", h.Alias, strings.ReplaceAll(string(h.Outcome), "_", " "))
		if h.Reason != "" {
			line += " - " + oneLine(h.Reason)
		}
		e.out("%s (+%d)", line, h.Added)
		for _, l := range h.Lines {
			if l.Kind == rotation.PreviewAdd {
				e.out("  + %s", l.Text)
			}
		}
	}
	for _, w := range p.Warnings {
		e.say("Note: %s", w)
	}
}
