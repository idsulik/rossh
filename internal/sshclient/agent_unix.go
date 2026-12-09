//go:build !windows

package sshclient

import (
	"fmt"
	"net"
)

// dialAgent connects to the agent's Unix socket: IdentityAgent if set,
// otherwise $SSH_AUTH_SOCK.
func dialAgent(identityAgent string) (net.Conn, error) {
	addr := agentAddress(identityAgent, "")
	if addr == "" {
		return nil, ErrNoAgent
	}
	conn, err := net.DialTimeout("unix", addr, agentDialTimeout)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAgent, err)
	}
	return conn, nil
}
