package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/rotation"
)

// markRotated records the paths of the key being rotated, the only keys
// ROSSH_PASSPHRASE applies to.
func (e *env) markRotated(paths ...string) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		e.rotated[filepath.Clean(p)] = true
	}
}

// markJobKeys marks the old key of a rotation job, where it lives now and
// where finishing archived it.
func (e *env) markJobKeys(job *rotation.Job) {
	if job == nil || !job.IsRotate() {
		return
	}
	e.markRotated(job.OldKey.PrivatePath)
	if rec := job.Finalize; rec != nil && rec.ArchiveDir != "" {
		e.markRotated(filepath.Join(rec.ArchiveDir, filepath.Base(job.OldKey.PrivatePath)))
	}
}

// passphrase implements keys.PassphraseFunc: ROSSH_PASSPHRASE for the key
// being rotated, else the terminal. Without either it fails, and the key is
// skipped like a declined prompt in the app.
func (e *env) passphrase(ctx context.Context, path string, attempt int) ([]byte, error) {
	if pw := os.Getenv(PassphraseEnv); pw != "" && e.rotated[filepath.Clean(path)] {
		if attempt > 1 {
			return nil, fmt.Errorf("%s does not hold the passphrase of %s: %w", PassphraseEnv, path, keys.ErrPassphraseCancelled)
		}
		return []byte(pw), nil
	}
	t, err := e.terminal()
	if err != nil {
		return nil, fmt.Errorf("%s is encrypted and there is %w for its passphrase; load it into ssh-agent, or set %s if it is the key being rotated: %w",
			path, errNoTTY, PassphraseEnv, keys.ErrPassphraseCancelled)
	}
	prompt := fmt.Sprintf("Passphrase for %s: ", path)
	if attempt > 1 {
		prompt = fmt.Sprintf("Wrong passphrase. Passphrase for %s (attempt %d of 3): ", path, attempt)
	}
	pw, err := t.secret(ctx, prompt)
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, fmt.Errorf("passphrase for %s: %w", path, keys.ErrPassphraseCancelled)
	}
	return pw, nil
}

// hostKey implements hostkeys.PromptFunc for a host that is not in
// known_hosts. Only --accept-new-hosts or a "yes" on the terminal trusts
// it; --yes never does. (A changed host key never gets here: the verifier
// refuses it outright.)
func (e *env) hostKey(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
	fp := ssh.FingerprintSHA256(key)
	if e.opts.acceptNewHosts {
		e.say("Trusting the new host key of %s (%s %s) and adding it to known_hosts.", host, key.Type(), fp)
		return true, nil
	}
	t, err := e.terminal()
	if err != nil {
		return false, fmt.Errorf("%s is not in known_hosts (%s %s) and there is %w to confirm it; check the fingerprint and rerun with --accept-new-hosts",
			host, key.Type(), fp, errNoTTY)
	}
	ans, err := t.ask(ctx, fmt.Sprintf("The authenticity of host %s can't be established.\n%s key fingerprint is %s.\nTrust it and add it to known_hosts? [y/N] ", host, key.Type(), fp))
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch strings.ToLower(ans) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// readNewPassphrase reads the new key's passphrase from the first line of
// stdin (--new-passphrase-stdin).
func (e *env) readNewPassphrase() (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := e.stdin.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				break
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			if b.Len() > 0 {
				break
			}
			return "", errors.New("--new-passphrase-stdin: no passphrase on stdin")
		}
	}
	pw := strings.TrimSuffix(b.String(), "\r")
	if pw == "" {
		return "", errors.New("--new-passphrase-stdin: the passphrase on stdin is empty")
	}
	return pw, nil
}
