package rotation

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

// Session is an authenticated connection to a host with authorized_keys
// access. Closing it releases the connection and abandons any request still
// in flight.
type Session interface {
	remote.Remote
	// AuthedWith is the fingerprint of the key that authenticated.
	AuthedWith() string
	// AuthedSigner is the signer of that key, or nil if the session cannot
	// hand it out. It may work only while the session is open (an agent
	// key).
	AuthedSigner() ssh.Signer
	// ServerVersion is the SSH version string the server sent, such as
	// "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", or "" if unknown.
	ServerVersion() string
	Close() error
}

// Connector opens sessions to hosts by inventory ID.
type Connector interface {
	Connect(ctx context.Context, hostID string, mode sshclient.AuthMode) (Session, error)
}

// extraSignerConnector is implemented by connectors that can offer more keys
// in default mode. During a job the engine passes the staged signer, so that
// hosts (and jump hosts) authenticate whether they currently trust the old
// key or the new one.
type extraSignerConnector interface {
	withExtra(signers []ssh.Signer) Connector
}

// SSHConnector connects over SSH: it resolves the host through the
// Inventory, dials it with the Dialer and opens authorized_keys access.
type SSHConnector struct {
	Inventory *inventory.Inventory
	Dialer    *sshclient.Dialer
}

// Connect implements Connector.
func (c *SSHConnector) Connect(ctx context.Context, hostID string, mode sshclient.AuthMode) (Session, error) {
	if c.Inventory == nil || c.Dialer == nil {
		return nil, errors.New("rotation: SSHConnector needs an Inventory and a Dialer")
	}
	hosts, err := c.Inventory.Hosts()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(hosts, func(h inventory.Host) bool { return h.ID == hostID })
	if i < 0 {
		return nil, fmt.Errorf("host %q is no longer in the inventory", hostID)
	}

	conn, err := c.Dialer.Dial(ctx, hosts[i].Config, mode)
	if err != nil {
		return nil, err
	}
	// The dialer bounds the login; bound opening the file transport too.
	timeout := c.Dialer.Timeout
	if timeout <= 0 {
		timeout = sshclient.DefaultTimeout
	}
	octx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rem, err := remote.Open(octx, conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &sshSession{Remote: rem, conn: conn}, nil
}

// withExtra returns a connector whose dialer also offers signers, after the
// agent and identity files.
func (c *SSHConnector) withExtra(signers []ssh.Signer) Connector {
	if c.Dialer == nil {
		return c
	}
	d := *c.Dialer
	d.Extra = append(slices.Clone(c.Dialer.Extra), signers...)
	return &SSHConnector{Inventory: c.Inventory, Dialer: &d}
}

type sshSession struct {
	remote.Remote
	conn *sshclient.Conn
}

func (s *sshSession) AuthedWith() string       { return s.conn.AuthedWith }
func (s *sshSession) AuthedSigner() ssh.Signer { return s.conn.AuthedSigner }
func (s *sshSession) Close() error             { return s.conn.Close() }

func (s *sshSession) ServerVersion() string {
	if s.conn.Client == nil {
		return ""
	}
	return string(s.conn.Client.ServerVersion())
}
