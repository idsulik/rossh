package sshclient

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrNoAgent is returned by Agent when no ssh-agent is configured or the
// configured one cannot be reached.
var ErrNoAgent = errors.New("no ssh-agent available")

// agentDialTimeout bounds connecting to a local agent socket or pipe.
const agentDialTimeout = 3 * time.Second

// Agent connects to the ssh-agent selected by identityAgent, the IdentityAgent
// value from ssh_config: empty or "SSH_AUTH_SOCK" means the SSH_AUTH_SOCK
// environment variable (on Windows, falling back to the OpenSSH agent pipe),
// "none" disables the agent, and anything else is a socket or pipe path. The
// caller must close the returned Closer.
func Agent(identityAgent string) (agent.ExtendedAgent, io.Closer, error) {
	conn, err := dialAgent(identityAgent)
	if err != nil {
		return nil, nil, err
	}
	return agent.NewClient(conn), conn, nil
}

// agentSigners returns the agent's keys as signers. An unavailable agent
// contributes no signers and no error. The Closer is nil when there are no
// signers; otherwise it must stay open until authentication is finished.
func agentSigners(identityAgent string) ([]ssh.Signer, io.Closer, error) {
	ag, closer, err := Agent(identityAgent)
	if err != nil {
		return nil, nil, nil
	}
	signers, err := ag.Signers()
	if err != nil {
		closer.Close()
		return nil, nil, fmt.Errorf("list ssh-agent keys: %w", err)
	}
	if len(signers) == 0 {
		closer.Close()
		return nil, nil, nil
	}
	return signers, closer, nil
}

// agentAddress resolves an IdentityAgent value to a socket or pipe address.
// It returns "" when the agent is disabled or nothing is configured and
// defaultAddr is empty.
func agentAddress(identityAgent, defaultAddr string) string {
	v := strings.TrimSpace(identityAgent)
	switch {
	case strings.EqualFold(v, "none"):
		return ""
	case v == "" || v == "SSH_AUTH_SOCK":
		if env := os.Getenv("SSH_AUTH_SOCK"); env != "" {
			return env
		}
		return defaultAddr
	}
	if strings.Contains(v, "$") {
		v = os.Expand(v, os.Getenv)
	}
	if v == "~" || strings.HasPrefix(v, "~/") || strings.HasPrefix(v, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			v = filepath.Join(home, v[1:])
		}
	}
	return v
}
