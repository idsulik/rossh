//go:build integration

package integration

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/network"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SSHUser is the account that exists in every test server.
const SSHUser = "alice"

// SSHDOptions configures a test server.
type SSHDOptions struct {
	// AuthorizedKeys is the exact content of alice's ~/.ssh/authorized_keys.
	AuthorizedKeys string
	// DisableSFTP removes the sftp subsystem from sshd_config.
	DisableSFTP bool
	// NoisyProfile makes alice's shell print "Welcome!" on login and before
	// every command run over SSH.
	NoisyProfile bool

	// networkName and aliases attach the container to a private network.
	networkName string
	aliases     []string
	// unpublished leaves port 22 unreachable from the host.
	unpublished bool
}

// SSHD is a running OpenSSH server in a container.
type SSHD struct {
	// Host and Port are where the test process reaches the server. For a
	// server reachable only through a jump host, they are the address seen
	// from the jump host.
	Host string
	Port int
	// HostKey is the server's Ed25519 host key.
	HostKey ssh.PublicKey

	container testcontainers.Container
}

// Addr returns Host and Port joined as host:port.
func (s *SSHD) Addr() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

const (
	sshdImageRepo  = "rossh-test-sshd"
	sshdImageTag   = "latest"
	startupTimeout = 2 * time.Minute
	authorizedKeys = "/home/" + SSHUser + "/.ssh/authorized_keys"
)

var (
	buildOnce  sync.Once
	sshdImage  string
	buildError error
)

// image builds the sshd image once per test binary.
func image(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		p, err := testcontainers.NewDockerProvider()
		if err != nil {
			buildError = err
			return
		}
		defer p.Close()
		req := testcontainers.ContainerRequest{FromDockerfile: testcontainers.FromDockerfile{
			Context:   "sshd",
			Repo:      sshdImageRepo,
			Tag:       sshdImageTag,
			KeepImage: true,
		}}
		sshdImage, buildError = p.BuildImage(ctx, &req)
	})
	if buildError != nil {
		t.Fatalf("build sshd image: %v", buildError)
	}
	return sshdImage
}

// StartSSHD starts a server and stops it when the test ends.
func StartSSHD(t *testing.T, opts SSHDOptions) *SSHD {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()

	sftp := "on"
	if opts.DisableSFTP {
		sftp = "off"
	}
	noisy := "0"
	if opts.NoisyProfile {
		noisy = "1"
	}
	customizers := []testcontainers.ContainerCustomizer{
		testcontainers.WithEnv(map[string]string{
			"AUTHORIZED_KEYS": opts.AuthorizedKeys,
			"SFTP":            sftp,
			"NOISY_PROFILE":   noisy,
		}),
		testcontainers.WithWaitStrategy(wait.ForLog("Server listening on").WithStartupTimeout(startupTimeout)),
	}
	if !opts.unpublished {
		customizers = append(customizers, testcontainers.WithExposedPorts("22/tcp"))
	}
	if opts.networkName != "" {
		customizers = append(customizers, network.WithNetworkName(opts.aliases, opts.networkName))
	}

	c, err := testcontainers.Run(ctx, image(t), customizers...)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start sshd: %v", err)
	}

	s := &SSHD{container: c}
	if opts.unpublished {
		s.Host, s.Port = opts.aliases[0], 22
	} else {
		host, err := c.Host(ctx)
		if err != nil {
			t.Fatalf("sshd host: %v", err)
		}
		port, err := c.MappedPort(ctx, "22/tcp")
		if err != nil {
			t.Fatalf("sshd port: %v", err)
		}
		s.Host, s.Port = host, int(port.Num())
	}

	pub, _, _, _, err := ssh.ParseAuthorizedKey(s.readFile(t, "/etc/ssh/ssh_host_ed25519_key.pub"))
	if err != nil {
		t.Fatalf("parse host key: %v", err)
	}
	s.HostKey = pub
	return s
}

// StartBastionPair starts a jump host and a target on a private network.
// The target publishes no port: it is reachable only through the bastion, at
// the address in its Host and Port. opts, if given, apply to both servers.
func StartBastionPair(t *testing.T, opts ...SSHDOptions) (bastion, target *SSHD) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), startupTimeout)
	defer cancel()

	nw, err := network.New(ctx)
	testcontainers.CleanupNetwork(t, nw)
	if err != nil {
		t.Fatalf("create network: %v", err)
	}

	var o SSHDOptions
	if len(opts) > 0 {
		o = opts[0]
	}
	o.networkName = nw.Name

	bo := o
	bo.aliases = []string{"bastion"}
	bastion = StartSSHD(t, bo)

	to := o
	to.aliases = []string{"target"}
	to.unpublished = true
	target = StartSSHD(t, to)
	return bastion, target
}

// Exec runs cmd with sh -c as root inside the container and returns its
// combined output. The test fails if the command exits non-zero.
func (s *SSHD) Exec(t *testing.T, cmd string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	code, r, err := s.container.Exec(ctx, []string{"sh", "-c", cmd}, tcexec.Multiplexed())
	if err != nil {
		t.Fatalf("exec %q: %v", cmd, err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("exec %q: read output: %v", cmd, err)
	}
	if code != 0 {
		t.Fatalf("exec %q: exit code %d: %s", cmd, code, out)
	}
	return string(out)
}

// ReadAuthorizedKeys returns the exact bytes of alice's authorized_keys.
func (s *SSHD) ReadAuthorizedKeys(t *testing.T) []byte {
	t.Helper()
	return s.readFile(t, authorizedKeys)
}

// SetAuthorizedKeys replaces alice's authorized_keys with content.
func (s *SSHD) SetAuthorizedKeys(t *testing.T, content string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := s.container.CopyToContainer(ctx, []byte(content), authorizedKeys, 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}
	s.Exec(t, "chown "+SSHUser+":"+SSHUser+" "+authorizedKeys)
}

func (s *SSHD) readFile(t *testing.T, path string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	rc, err := s.container.CopyFileFromContainer(ctx, path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	defer rc.Close()
	var b bytes.Buffer
	if _, err := io.Copy(&b, rc); err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b.Bytes()
}

// KnownHostsLine returns the known_hosts entry for the server as addressed
// by Host and Port.
func (s *SSHD) KnownHostsLine() string {
	return knownhosts.Normalize(s.Addr()) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostKey)))
}
