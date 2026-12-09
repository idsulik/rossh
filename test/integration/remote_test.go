//go:build integration

package integration

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/idsulik/rossh/internal/remote"
	"github.com/idsulik/rossh/internal/sshclient"
)

const aliceSSH = "/home/" + SSHUser + "/.ssh"

// transports runs fn once against a server with SFTP and once against a
// server without it, where the shell fallback is used.
func transports(t *testing.T, fn func(t *testing.T, transport string, opts SSHDOptions)) {
	t.Run("sftp", func(t *testing.T) { fn(t, "sftp", SSHDOptions{}) })
	t.Run("shell", func(t *testing.T) { fn(t, "shell", SSHDOptions{DisableSFTP: true, NoisyProfile: true}) })
}

// openRemote starts a server with opts, logs in as alice with a fresh key
// and opens a Remote over that connection.
func openRemote(t *testing.T, opts SSHDOptions, wantTransport string) (*SSHD, *sshclient.Conn, remote.Remote, userKey) {
	t.Helper()
	key := newUserKey(t, "id_ed25519")
	if opts.AuthorizedKeys == "" {
		opts.AuthorizedKeys = key.line + "\n"
	}
	srv := StartSSHD(t, opts)
	d := newDialer(writeKnownHosts(t, srv.KnownHostsLine()))
	conn, err := d.Dial(context.Background(), hostConfig(srv, "srv", key), sshclient.AuthMode{Only: key.signer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	r, err := remote.Open(context.Background(), conn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if got := remote.Transport(r); got != wantTransport {
		t.Fatalf("Transport = %q, want %q", got, wantTransport)
	}
	return srv, conn, r, key
}

// statFile returns "<octal mode> <owner>:<group> <inode>" for path, or ""
// if it does not exist.
func statFile(t *testing.T, srv *SSHD, path string) string {
	t.Helper()
	return strings.TrimSpace(srv.Exec(t, "stat -c '%a %U:%G %i' "+path+" 2>/dev/null || true"))
}

func modeOwner(s string) string {
	f := strings.Fields(s)
	if len(f) < 2 {
		return s
	}
	return f[0] + " " + f[1]
}

func listSSHDir(t *testing.T, srv *SSHD) string {
	t.Helper()
	return strings.TrimSpace(srv.Exec(t, "ls -A "+aliceSSH))
}

func TestSFTPReadWriteAtomicPreservesMode(t *testing.T) {
	srv, _, r, key := openRemote(t, SSHDOptions{}, "sftp")
	ctx := context.Background()
	ak := aliceSSH + "/authorized_keys"
	srv.Exec(t, "chmod 640 "+ak)
	before := statFile(t, srv, ak)

	if err := r.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	data, info, err := r.ReadAuthorizedKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != key.line+"\n" {
		t.Fatalf("read = %q", data)
	}
	if info != (remote.FileInfo{Exists: true, Mode: 0o640}) {
		t.Fatalf("info = %+v", info)
	}

	content := []byte(key.line + "\n# managed\r\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample other\r\nlast line without newline")
	if err := r.WriteAuthorizedKeys(ctx, content, info.Mode); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := srv.ReadAuthorizedKeys(t); !bytes.Equal(got, content) {
		t.Fatalf("file = %q, want %q", got, content)
	}
	after := statFile(t, srv, ak)
	if modeOwner(after) != "640 alice:alice" {
		t.Fatalf("after write: %s", after)
	}
	if strings.Fields(after)[2] == strings.Fields(before)[2] {
		t.Fatalf("inode unchanged (%s): the file was rewritten in place, not replaced by rename", after)
	}
	if got := listSSHDir(t, srv); got != "authorized_keys" {
		t.Fatalf(".ssh contains %q", got)
	}
	data, info, err = r.ReadAuthorizedKeys(ctx)
	if err != nil || !bytes.Equal(data, content) || info.Mode != 0o640 {
		t.Fatalf("read back = %q %+v %v", data, info, err)
	}

	// A different mode is applied.
	if err := r.WriteAuthorizedKeys(ctx, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := modeOwner(statFile(t, srv, ak)); got != "600 alice:alice" {
		t.Fatalf("after second write: %s", got)
	}

	// The written file still lets alice log in.
	d := newDialer(writeKnownHosts(t, srv.KnownHostsLine()))
	conn, err := d.Dial(ctx, hostConfig(srv, "srv", key), sshclient.AuthMode{Only: key.signer})
	if err != nil {
		t.Fatalf("login after write: %v", err)
	}
	conn.Close()
}

func TestBackupCopiesBytesAndMode(t *testing.T) {
	transports(t, func(t *testing.T, transport string, opts SSHDOptions) {
		srv, _, r, key := openRemote(t, opts, transport)
		ctx := context.Background()
		content := key.line + "\r\n# comment\n\nlast"
		srv.SetAuthorizedKeys(t, content)
		srv.Exec(t, "chmod 644 "+aliceSSH+"/authorized_keys")
		baseline := listSSHDir(t, srv)

		p, err := r.Backup(ctx, "20261208T101500Z")
		if err != nil {
			t.Fatalf("Backup: %v", err)
		}
		if want := ".ssh/authorized_keys.rossh-20261208T101500Z"; p != want {
			t.Fatalf("path = %q, want %q", p, want)
		}
		full := "/home/" + SSHUser + "/" + p
		if got := srv.readFile(t, full); string(got) != content {
			t.Fatalf("backup = %q, want %q", got, content)
		}
		if got := modeOwner(statFile(t, srv, full)); got != "644 alice:alice" {
			t.Fatalf("backup stat = %s", got)
		}
		if got := srv.ReadAuthorizedKeys(t); string(got) != content {
			t.Fatalf("original changed: %q", got)
		}

		// The same timestamp never overwrites an existing backup.
		srv.SetAuthorizedKeys(t, "changed\n")
		if _, err := r.Backup(ctx, "20261208T101500Z"); !errors.Is(err, fs.ErrExist) {
			t.Fatalf("duplicate backup: err = %v, want fs.ErrExist", err)
		}
		if got := srv.readFile(t, full); string(got) != content {
			t.Fatalf("backup overwritten: %q", got)
		}

		// Remove deletes backups only.
		if err := r.Remove(ctx, ".ssh/authorized_keys"); err == nil {
			t.Fatal("Remove(authorized_keys) succeeded")
		}
		if err := r.Remove(ctx, p); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		if got := listSSHDir(t, srv); got != baseline {
			t.Fatalf(".ssh contains %q", got)
		}
		if err := r.Remove(ctx, p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("second Remove: err = %v, want fs.ErrNotExist", err)
		}
	})
}

func TestSymlinkReported(t *testing.T) {
	transports(t, func(t *testing.T, transport string, opts SSHDOptions) {
		srv, _, r, key := openRemote(t, opts, transport)
		ctx := context.Background()
		ak := aliceSSH + "/authorized_keys"
		real := "/home/" + SSHUser + "/real_keys"
		baseline := listSSHDir(t, srv)
		srv.Exec(t, "mv "+ak+" "+real+" && ln -s "+real+" "+ak+" && chown -h alice:alice "+ak)

		data, info, err := r.ReadAuthorizedKeys(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !info.Exists || !info.IsSymlink || data != nil {
			t.Fatalf("read = %q %+v", data, info)
		}
		if err := r.WriteAuthorizedKeys(ctx, []byte("replaced\n"), 0o600); !errors.Is(err, remote.ErrSymlink) {
			t.Fatalf("write: err = %v, want ErrSymlink", err)
		}
		if _, err := r.Backup(ctx, "20261208T101500Z"); !errors.Is(err, remote.ErrSymlink) {
			t.Fatalf("backup: err = %v, want ErrSymlink", err)
		}
		if got := strings.TrimSpace(srv.Exec(t, "readlink "+ak)); got != real {
			t.Fatalf("symlink now points to %q", got)
		}
		if got := srv.readFile(t, real); string(got) != key.line+"\n" {
			t.Fatalf("symlink target changed: %q", got)
		}
		if got := listSSHDir(t, srv); got != baseline {
			t.Fatalf(".ssh contains %q", got)
		}
	})
}

func TestRemoteShellFallbackIgnoresNoise(t *testing.T) {
	srv, conn, r, key := openRemote(t, SSHDOptions{DisableSFTP: true, NoisyProfile: true}, "shell")
	ctx := context.Background()

	// The server really is noisy: the banner precedes command output.
	if got := run(t, conn, "echo hi"); got != "Welcome!\nhi" {
		t.Fatalf("noisy shell output = %q", got)
	}

	if err := r.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	data, info, err := r.ReadAuthorizedKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != key.line+"\n" || info != (remote.FileInfo{Exists: true, Mode: 0o600}) {
		t.Fatalf("read = %q %+v", data, info)
	}

	content := []byte(key.line + "\r\n# Welcome!\r\n\r\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample other\r\nno trailing newline")
	if err := r.WriteAuthorizedKeys(ctx, content, 0o640); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := srv.ReadAuthorizedKeys(t); !bytes.Equal(got, content) {
		t.Fatalf("file = %q, want %q", got, content)
	}
	if got := modeOwner(statFile(t, srv, aliceSSH+"/authorized_keys")); got != "640 alice:alice" {
		t.Fatalf("stat = %s", got)
	}
	data, info, err = r.ReadAuthorizedKeys(ctx)
	if err != nil || !bytes.Equal(data, content) || info != (remote.FileInfo{Exists: true, Mode: 0o640}) {
		t.Fatalf("read back = %q %+v %v", data, info, err)
	}
	if got := listSSHDir(t, srv); got != "authorized_keys\nenvironment" {
		t.Fatalf(".ssh contains %q", got)
	}
}

func TestMissingSSHDirCreated(t *testing.T) {
	transports(t, func(t *testing.T, transport string, opts SSHDOptions) {
		// The noisy profile relies on ~/.ssh/environment, which is
		// removed here; only the missing directory matters.
		opts.NoisyProfile = false
		srv, _, r, key := openRemote(t, opts, transport)
		ctx := context.Background()
		srv.Exec(t, "rm -rf "+aliceSSH)

		data, info, err := r.ReadAuthorizedKeys(ctx)
		if err != nil || info.Exists || data != nil {
			t.Fatalf("read = %q %+v %v", data, info, err)
		}
		content := []byte(key.line + "\n")
		if err := r.WriteAuthorizedKeys(ctx, content, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if got := modeOwner(statFile(t, srv, aliceSSH)); got != "700 alice:alice" {
			t.Fatalf(".ssh stat = %s", got)
		}
		if got := modeOwner(statFile(t, srv, aliceSSH+"/authorized_keys")); got != "600 alice:alice" {
			t.Fatalf("authorized_keys stat = %s", got)
		}
		if got := srv.ReadAuthorizedKeys(t); !bytes.Equal(got, content) {
			t.Fatalf("file = %q", got)
		}
	})
}

func TestForeignOwnerRefused(t *testing.T) {
	transports(t, func(t *testing.T, transport string, opts SSHDOptions) {
		srv, _, r, key := openRemote(t, opts, transport)
		ctx := context.Background()
		ak := aliceSSH + "/authorized_keys"
		backup := ".ssh/authorized_keys.rossh-20261208T101500Z"
		// root takes over authorized_keys, still readable by alice. alice
		// owns .ssh, so only the ownership check prevents a rename over it.
		srv.Exec(t, "chown root:root "+ak+" && chmod 644 "+ak+
			" && cp "+ak+" /home/alice/"+backup+" && chown alice:alice /home/alice/"+backup)
		baseline := listSSHDir(t, srv)
		want := key.line + "\n"

		data, info, err := r.ReadAuthorizedKeys(ctx)
		if err != nil || string(data) != want || info != (remote.FileInfo{Exists: true, Mode: 0o644}) {
			t.Fatalf("read = %q %+v %v", data, info, err)
		}
		if err := r.WriteAuthorizedKeys(ctx, []byte("replaced\n"), 0o600); !errors.Is(err, remote.ErrForeignOwner) {
			t.Fatalf("write: err = %v, want ErrForeignOwner", err)
		}
		if _, err := r.Backup(ctx, "20261208T101501Z"); !errors.Is(err, remote.ErrForeignOwner) {
			t.Fatalf("backup: err = %v, want ErrForeignOwner", err)
		}
		if err := r.Remove(ctx, backup); !errors.Is(err, remote.ErrForeignOwner) {
			t.Fatalf("remove: err = %v, want ErrForeignOwner", err)
		}
		if got := srv.ReadAuthorizedKeys(t); string(got) != want {
			t.Fatalf("authorized_keys changed: %q", got)
		}
		if got := modeOwner(statFile(t, srv, ak)); got != "644 root:root" {
			t.Fatalf("authorized_keys stat = %s", got)
		}
		if got := listSSHDir(t, srv); got != baseline {
			t.Fatalf(".ssh contains %q, want %q", got, baseline)
		}
	})
}
