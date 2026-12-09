package gitprov

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/hostkeys"
	"github.com/idsulik/rossh/internal/sshclient"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// SSHVerifier verifies keys with an in-process SSH login, through the same
// dialer, and so the same known_hosts checks, as every other connection:
// an unknown provider host is shown to the user first, and a changed host
// key is a hard stop.
//
// A key counts as accepted when the SSH authentication with that key alone
// succeeds. Git hosts end the session right after (they give no shell), so
// nothing is run: the connection is closed as soon as it is authenticated.
type SSHVerifier struct {
	Dialer *sshclient.Dialer
	// Resolve, if set, applies the user's ssh_config to the endpoint's
	// host (HostName, Port, ProxyJump, UserKnownHostsFile), as
	// "ssh git@github.com" would. The user name is always the endpoint's.
	Resolve func(alias string) sshconfig.HostConfig
}

// VerifyKey implements Verifier.
func (v *SSHVerifier) VerifyKey(ctx context.Context, ep Endpoint, signer ssh.Signer) error {
	if v.Dialer == nil {
		return errors.New("gitprov: SSHVerifier needs a Dialer")
	}
	if signer == nil {
		return errors.New("no key to verify")
	}
	hc := sshconfig.HostConfig{Alias: ep.Host, HostName: ep.Host, Port: ep.Port}
	if v.Resolve != nil {
		r := v.Resolve(ep.Host)
		if r.HostName != "" {
			hc.HostName = r.HostName
		}
		if hc.Port == 0 {
			hc.Port = r.Port
		}
		hc.ProxyJump = r.ProxyJump
		hc.ProxyCommand = r.ProxyCommand
		hc.UserKnownHostsFiles = r.UserKnownHostsFiles
		hc.IdentityFiles, hc.IdentitiesOnly, hc.IdentityAgent = r.IdentityFiles, r.IdentitiesOnly, r.IdentityAgent
	}
	if hc.Port == 0 {
		hc.Port = 22
	}
	hc.User = ep.User

	conn, err := v.Dialer.Dial(ctx, hc, sshclient.AuthMode{Only: signer})
	if err != nil {
		if errors.Is(err, hostkeys.ErrHostKeyMismatch) || errors.Is(err, hostkeys.ErrHostKeyRejected) ||
			errors.Is(err, sshclient.ErrProxyCommandUnsupported) || errors.Is(err, context.Canceled) {
			return Permanent(err)
		}
		return err
	}
	want := ssh.FingerprintSHA256(signer.PublicKey())
	authed := conn.AuthedWith
	conn.Close()
	if authed != want {
		return fmt.Errorf("%s: the login was not authenticated by the new key", ep)
	}
	return nil
}
