//go:build windows

package sshclient

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
)

// openSSHAgentPipe is the named pipe of the Windows OpenSSH agent service.
const openSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

// dialAgent connects to the agent: IdentityAgent if set, otherwise
// %SSH_AUTH_SOCK%, otherwise the Windows OpenSSH agent pipe. Named pipe
// paths are dialed with winio; any other path is treated as an AF_UNIX
// socket.
func dialAgent(identityAgent string) (net.Conn, error) {
	addr := agentAddress(identityAgent, openSSHAgentPipe)
	if addr == "" {
		return nil, ErrNoAgent
	}
	var (
		conn net.Conn
		err  error
	)
	if isNamedPipe(addr) {
		ctx, cancel := context.WithTimeout(context.Background(), agentDialTimeout)
		defer cancel()
		conn, err = winio.DialPipeContext(ctx, addr)
	} else {
		conn, err = net.DialTimeout("unix", addr, agentDialTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoAgent, err)
	}
	return conn, nil
}

func isNamedPipe(addr string) bool {
	a := strings.ReplaceAll(addr, "/", `\`)
	return strings.HasPrefix(strings.ToLower(a), `\\.\pipe\`)
}
