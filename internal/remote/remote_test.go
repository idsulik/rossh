package remote

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

// fakeBackend is an in-memory backend that records every call.
type fakeBackend struct {
	files map[string]fakeFile
	calls []string
}

type fakeFile struct {
	data    []byte
	mode    fs.FileMode
	symlink bool
	foreign bool // owned by another user
}

func newFakeBackend() *fakeBackend { return &fakeBackend{files: map[string]fakeFile{}} }

func (f *fakeBackend) read(_ context.Context, p string) ([]byte, FileInfo, error) {
	f.calls = append(f.calls, "read "+p)
	ff, ok := f.files[p]
	switch {
	case !ok:
		return nil, FileInfo{}, nil
	case ff.symlink:
		return nil, FileInfo{Exists: true, IsSymlink: true, Mode: 0o777}, nil
	}
	return bytes.Clone(ff.data), FileInfo{Exists: true, Mode: ff.mode}, nil
}

func (f *fakeBackend) write(_ context.Context, p string, data []byte, mode fs.FileMode, replace bool) error {
	f.calls = append(f.calls, "write "+p)
	if ff, ok := f.files[p]; ok {
		if ff.symlink {
			return ErrSymlink
		}
		if ff.foreign {
			return ErrForeignOwner
		}
		if !replace {
			return fs.ErrExist
		}
	}
	f.files[p] = fakeFile{data: bytes.Clone(data), mode: mode}
	return nil
}

func (f *fakeBackend) remove(_ context.Context, p string) error {
	f.calls = append(f.calls, "remove "+p)
	ff, ok := f.files[p]
	if !ok {
		return fs.ErrNotExist
	}
	if ff.foreign {
		return ErrForeignOwner
	}
	delete(f.files, p)
	return nil
}

func (f *fakeBackend) checkOwner(_ context.Context, p string) error {
	f.calls = append(f.calls, "checkOwner "+p)
	if ff, ok := f.files[p]; ok && ff.foreign {
		return ErrForeignOwner
	}
	return nil
}

func (f *fakeBackend) ping(context.Context) error {
	f.calls = append(f.calls, "ping")
	return nil
}

func TestRemoveRejectsForeignPaths(t *testing.T) {
	fb := newFakeBackend()
	fb.files[AuthorizedKeysPath] = fakeFile{data: []byte("k\n"), mode: 0o600}
	r := &remote{b: fb}
	for _, p := range []string{
		".ssh/authorized_keys",
		"../x",
		"/etc/passwd",
		"",
		".ssh/authorized_keys.rossh-",
		".ssh/authorized_keys.rossh-20261208T101500",
		".ssh/authorized_keys.rossh-20261208T101500Z/../../x",
		".ssh/authorized_keys.rossh-20261208T101500Z\n",
		"/home/alice/.ssh/authorized_keys.rossh-20261208T101500Z",
		"./.ssh/authorized_keys.rossh-20261208T101500Z",
		".ssh/../.ssh/authorized_keys.rossh-20261208T101500Z",
		".ssh/authorized_keys2.rossh-20261208T101500Z",
	} {
		if err := r.Remove(context.Background(), p); err == nil {
			t.Errorf("Remove(%q) succeeded", p)
		}
	}
	if len(fb.calls) != 0 {
		t.Fatalf("backend was called for rejected paths: %v", fb.calls)
	}
	if _, ok := fb.files[AuthorizedKeysPath]; !ok {
		t.Fatal("authorized_keys was removed")
	}

	good := ".ssh/authorized_keys.rossh-20261208T101500Z"
	fb.files[good] = fakeFile{data: []byte("k\n"), mode: 0o600}
	if err := r.Remove(context.Background(), good); err != nil {
		t.Fatalf("Remove(%q): %v", good, err)
	}
	if _, ok := fb.files[good]; ok {
		t.Fatal("backup still present")
	}
}

func TestExtractFramedOutput(t *testing.T) {
	const nonce = "0123456789abcdef"
	out := []byte("Welcome!\nlast login: today\n" +
		"__ROSSH_BEGIN_0123456789abcdef__\nok\r\npayload\n__ROSSH_END_0123456789abcdef__\n" +
		"Goodbye!\n")
	got, err := extractFramed(out, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if want := "ok\r\npayload"; string(got) != want {
		t.Fatalf("payload = %q, want %q", got, want)
	}

	for name, bad := range map[string]string{
		"no frame":     "Welcome!\n",
		"no end":       "__ROSSH_BEGIN_0123456789abcdef__\nok\n",
		"other nonce":  "__ROSSH_BEGIN_ffffffffffffffff__\nok\n__ROSSH_END_ffffffffffffffff__\n",
		"end before":   "__ROSSH_END_0123456789abcdef__\n__ROSSH_BEGIN_0123456789abcdef__\nok\n",
		"two frames":   "__ROSSH_BEGIN_0123456789abcdef__\na\n__ROSSH_END_0123456789abcdef__\n__ROSSH_BEGIN_0123456789abcdef__\nb\n__ROSSH_END_0123456789abcdef__\n",
		"empty output": "",
	} {
		if p, err := extractFramed([]byte(bad), nonce); err == nil {
			t.Errorf("%s: extracted %q, want error", name, p)
		}
	}
}

func TestBackupNamingAndMode(t *testing.T) {
	fb := newFakeBackend()
	content := []byte("ssh-ed25519 AAAA one\r\nssh-ed25519 AAAA two")
	fb.files[AuthorizedKeysPath] = fakeFile{data: content, mode: 0o640}
	r := &remote{b: fb}
	ctx := context.Background()

	for _, ts := range []string{"", "2026-12-08", "20261208T101500", "20261208T101500Z/../x", "20261208t101500z"} {
		if _, err := r.Backup(ctx, ts); err == nil {
			t.Errorf("Backup(%q) succeeded", ts)
		}
	}

	p, err := r.Backup(ctx, "20261208T101500Z")
	if err != nil {
		t.Fatal(err)
	}
	if want := ".ssh/authorized_keys.rossh-20261208T101500Z"; p != want {
		t.Fatalf("path = %q, want %q", p, want)
	}
	got := fb.files[p]
	if !bytes.Equal(got.data, content) || got.mode != 0o640 {
		t.Fatalf("backup = %q mode %o", got.data, got.mode)
	}
	if _, err := r.Backup(ctx, "20261208T101500Z"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second backup with the same timestamp: err = %v, want fs.ErrExist", err)
	}

	fb.files[AuthorizedKeysPath] = fakeFile{symlink: true}
	if _, err := r.Backup(ctx, "20261208T101501Z"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("backup of a symlink: err = %v, want ErrSymlink", err)
	}
	delete(fb.files, AuthorizedKeysPath)
	if _, err := r.Backup(ctx, "20261208T101502Z"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("backup of a missing file: err = %v, want fs.ErrNotExist", err)
	}
}

func TestWriteRejectsUnsafeModes(t *testing.T) {
	fb := newFakeBackend()
	r := &remote{b: fb}
	for _, m := range []fs.FileMode{0, 0o200, 0o1600, fs.ModeSymlink | 0o600, fs.ModeDir | 0o700} {
		if err := r.WriteAuthorizedKeys(context.Background(), []byte("k\n"), m); err == nil {
			t.Errorf("WriteAuthorizedKeys with mode %v succeeded", m)
		}
	}
	if len(fb.calls) != 0 {
		t.Fatalf("backend was called: %v", fb.calls)
	}
	if err := r.WriteAuthorizedKeys(context.Background(), []byte("k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestParsePerms(t *testing.T) {
	for _, tc := range []struct {
		in   string
		kind byte
		mode fs.FileMode
	}{
		{"-rw-------", '-', 0o600},
		{"-rw-r--r--", '-', 0o644},
		{"-rw-r-----.", '-', 0o640},
		{"-rwxr-xr-x+", '-', 0o755},
		{"lrwxrwxrwx", 'l', 0o777},
		{"drwx------@", 'd', 0o700},
		{"-rwsr-Sr-T", '-', 0o744},
	} {
		kind, mode, err := parsePerms(tc.in)
		if err != nil {
			t.Errorf("parsePerms(%q): %v", tc.in, err)
			continue
		}
		if kind != tc.kind || mode != tc.mode {
			t.Errorf("parsePerms(%q) = %c %o, want %c %o", tc.in, kind, mode, tc.kind, tc.mode)
		}
	}
	for _, bad := range []string{"", "-rw", "-rw-------x", "?rw-------", "-rq-------"} {
		if _, _, err := parsePerms(bad); err == nil {
			t.Errorf("parsePerms(%q) succeeded", bad)
		}
	}
}

// localShell runs the shell backend's commands with the local sh, the way a
// remote login shell would, with HOME set to a temporary directory. Every
// command it runs is recorded, and noise is added around the output.
type localShell struct {
	home string
	path string // PATH for the commands, if set
	mu   sync.Mutex
	cmds []string
}

func newLocalShell(t *testing.T) *localShell {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires a POSIX shell")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not found")
	}
	return &localShell{home: t.TempDir()}
}

func (l *localShell) run(ctx context.Context, cmd string, stdin []byte) ([]byte, []byte, error) {
	l.mu.Lock()
	l.cmds = append(l.cmds, cmd)
	l.mu.Unlock()
	c := exec.CommandContext(ctx, "sh", "-c", cmd)
	c.Dir = l.home
	c.Env = append(os.Environ(), "HOME="+l.home)
	if l.path != "" {
		c.Env = append(c.Env, "PATH="+l.path)
	}
	c.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	noisy := append([]byte("Welcome!\n__ROSSH_BEGIN_x__\n"), out.Bytes()...)
	noisy = append(noisy, "Goodbye!\n"...)
	return noisy, errb.Bytes(), err
}

func perm(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// exerciseRemote runs the behaviour shared by all transports against r,
// whose login directory is home on the local file system.
func exerciseRemote(t *testing.T, r Remote, home string) {
	t.Helper()
	ctx := context.Background()
	sshDir := filepath.Join(home, ".ssh")
	ak := filepath.Join(sshDir, "authorized_keys")

	if err := r.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	// Missing ~/.ssh: reported as absent, then created 0700 on write.
	data, info, err := r.ReadAuthorizedKeys(ctx)
	if err != nil || info.Exists || data != nil {
		t.Fatalf("read missing = %q %+v %v", data, info, err)
	}
	content := []byte("ssh-ed25519 AAAA one\r\n# comment\r\n\r\nssh-ed25519 AAAA two")
	if err := r.WriteAuthorizedKeys(ctx, content, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if m := perm(t, sshDir); m != 0o700 {
		t.Fatalf(".ssh mode = %o", m)
	}
	if got, _ := os.ReadFile(ak); !bytes.Equal(got, content) {
		t.Fatalf("file = %q", got)
	}
	data, info, err = r.ReadAuthorizedKeys(ctx)
	if err != nil || !bytes.Equal(data, content) || info != (FileInfo{Exists: true, Mode: 0o600}) {
		t.Fatalf("read = %q %+v %v", data, info, err)
	}

	// Mode is applied, arbitrary bytes and long content survive the round trip.
	var all []byte
	for i := 0; i < 64; i++ {
		for b := 0; b < 256; b++ {
			all = append(all, byte(b))
		}
	}
	if err := r.WriteAuthorizedKeys(ctx, all, 0o640); err != nil {
		t.Fatal(err)
	}
	data, info, err = r.ReadAuthorizedKeys(ctx)
	if err != nil || !bytes.Equal(data, all) || info.Mode != 0o640 {
		t.Fatalf("binary round trip: len %d mode %o err %v", len(data), info.Mode, err)
	}

	// Empty file.
	if err := r.WriteAuthorizedKeys(ctx, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	data, info, err = r.ReadAuthorizedKeys(ctx)
	if err != nil || len(data) != 0 || !info.Exists {
		t.Fatalf("empty = %q %+v %v", data, info, err)
	}

	// Backup and remove.
	if err := r.WriteAuthorizedKeys(ctx, content, 0o640); err != nil {
		t.Fatal(err)
	}
	p, err := r.Backup(ctx, "20261208T101500Z")
	if err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(home, filepath.FromSlash(p))
	if got, _ := os.ReadFile(bp); !bytes.Equal(got, content) || perm(t, bp) != 0o640 {
		t.Fatalf("backup = %q mode %o", got, perm(t, bp))
	}
	if _, err := r.Backup(ctx, "20261208T101500Z"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("duplicate backup: %v", err)
	}
	if err := r.Remove(ctx, p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(bp); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("backup still present: %v", err)
	}
	if err := r.Remove(ctx, p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("second remove: %v", err)
	}

	// No temporary files are left behind.
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "authorized_keys" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf(".ssh contains %v", names)
	}

	// Symlinks are reported and never written through.
	target := filepath.Join(home, "real_keys")
	if err := os.WriteFile(target, []byte("real\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ak); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, ak); err != nil {
		t.Fatal(err)
	}
	data, info, err = r.ReadAuthorizedKeys(ctx)
	if err != nil || !info.Exists || !info.IsSymlink || data != nil {
		t.Fatalf("symlink read = %q %+v %v", data, info, err)
	}
	if err := r.WriteAuthorizedKeys(ctx, []byte("x\n"), 0o600); !errors.Is(err, ErrSymlink) {
		t.Fatalf("write through symlink: %v", err)
	}
	if _, err := r.Backup(ctx, "20261208T101501Z"); !errors.Is(err, ErrSymlink) {
		t.Fatalf("backup of symlink: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "real\n" {
		t.Fatalf("symlink target changed: %q", got)
	}
	if fi, _ := os.Lstat(ak); fi.Mode()&fs.ModeSymlink == 0 {
		t.Fatal("symlink was replaced")
	}

	// A directory in place of authorized_keys is an error, not "missing".
	if err := os.Remove(ak); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ak, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.ReadAuthorizedKeys(ctx); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("read directory: %v", err)
	}
	if err := r.WriteAuthorizedKeys(ctx, []byte("x\n"), 0o600); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("write over directory: %v", err)
	}
	if err := os.Remove(ak); err != nil {
		t.Fatal(err)
	}

	// A cancelled context stops before anything runs.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.WriteAuthorizedKeys(cctx, content, 0o600); !errors.Is(err, context.Canceled) {
		t.Fatalf("write with cancelled context: %v", err)
	}
	if _, err := os.Lstat(ak); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cancelled write created the file: %v", err)
	}
}

func TestShellBackendLocal(t *testing.T) {
	ls := newLocalShell(t)
	exerciseRemote(t, &remote{b: &shellBackend{run: ls.run}}, ls.home)
	checkScripts(t, ls.cmds)
}

// checkScripts verifies that every command is a single sh -c line that is
// safe under any login shell: no newlines (csh), no backslashes (fish), no
// history expansion characters and no nested single quotes.
func checkScripts(t *testing.T, cmds []string) {
	t.Helper()
	if len(cmds) == 0 {
		t.Fatal("no commands were run")
	}
	for _, cmd := range cmds {
		if !strings.HasPrefix(cmd, "sh -c '") || !strings.HasSuffix(cmd, "'") {
			t.Fatalf("command is not sh -c '<script>': %.60q", cmd)
		}
		script := cmd[len("sh -c '") : len(cmd)-1]
		if i := strings.IndexAny(script, "'\\!\n\r"); i >= 0 {
			t.Fatalf("script contains %q: %.80q", script[i], script[max(0, i-30):])
		}
	}
}

func TestShellBackendErrors(t *testing.T) {
	ls := newLocalShell(t)
	ctx := context.Background()

	// A failing command with no frame is an error that carries stderr.
	failing := &remote{b: &shellBackend{run: func(ctx context.Context, cmd string, stdin []byte) ([]byte, []byte, error) {
		return []byte("Welcome!\n"), []byte("sh: not found\n"), errors.New("exit status 127")
	}}}
	if err := failing.Ping(ctx); err == nil || !strings.Contains(err.Error(), "sh: not found") {
		t.Fatalf("Ping error = %v", err)
	}

	// Output with no frame and a zero exit status is rejected.
	silent := &remote{b: &shellBackend{run: func(ctx context.Context, cmd string, stdin []byte) ([]byte, []byte, error) {
		return []byte("ok\n"), nil, nil
	}}}
	if _, _, err := silent.ReadAuthorizedKeys(ctx); err == nil {
		t.Fatal("unframed output accepted")
	}

	// ~/.ssh that is a file cannot be used.
	if err := os.WriteFile(filepath.Join(ls.home, ".ssh"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := &remote{b: &shellBackend{run: ls.run}}
	if err := r.WriteAuthorizedKeys(ctx, []byte("x\n"), 0o600); err == nil {
		t.Fatal("write with ~/.ssh as a file succeeded")
	}

	// A cancelled context stops before anything runs.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.Ping(cctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Ping with cancelled context: %v", err)
	}
}

// toolDir returns a directory for PATH holding symlinks to the named tools
// and a script for each entry of fakes (name to script body). A name may
// not be both a tool and a fake, and fakes are created with O_EXCL, so
// writing a fake can never follow a symlink and overwrite a real binary.
func toolDir(t *testing.T, fakes map[string]string, tools ...string) string {
	t.Helper()
	for _, tool := range tools {
		if _, ok := fakes[tool]; ok {
			t.Fatalf("toolDir: %q is both a real tool and a fake", tool)
		}
	}
	bin := t.TempDir()
	for _, tool := range tools {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not found", tool)
		}
		if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range fakes {
		f, err := os.OpenFile(filepath.Join(bin, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("#!/bin/sh\n" + body + "\n"); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return bin
}

// scriptTools returns a fresh list of the external commands the shell
// scripts use, without the codec tools (base64, openssl), plus extra and
// minus the names in without. Each call returns a new slice, so callers
// can never alias or modify a shared list.
func scriptTools(extra []string, without ...string) []string {
	tools := []string{"sh", "ls", "cut", "wc", "tr", "chmod", "mkdir", "mv", "rm", "sync", "id"}
	tools = slices.DeleteFunc(tools, func(s string) bool { return slices.Contains(without, s) })
	return append(tools, extra...)
}

// TestShellBackendOpenSSLFallback hides a working base64 behind one that
// prints garbage, so the probe must reject it and use openssl instead.
func TestShellBackendOpenSSLFallback(t *testing.T) {
	ls := newLocalShell(t)
	ls.path = toolDir(t, map[string]string{"base64": "echo garbage"}, scriptTools([]string{"openssl"})...)
	exerciseRemote(t, &remote{b: &shellBackend{run: ls.run}}, ls.home)
}

func TestRemoteChecksAuthorizedKeysOwner(t *testing.T) {
	fb := newFakeBackend()
	content := []byte("k\n")
	backup := ".ssh/authorized_keys.rossh-20261208T101500Z"
	fb.files[AuthorizedKeysPath] = fakeFile{data: content, mode: 0o600, foreign: true}
	fb.files[backup] = fakeFile{data: content, mode: 0o600}
	r := &remote{b: fb}
	ctx := context.Background()

	if data, _, err := r.ReadAuthorizedKeys(ctx); err != nil || !bytes.Equal(data, content) {
		t.Fatalf("read = %q %v", data, err)
	}
	if err := r.WriteAuthorizedKeys(ctx, []byte("x\n"), 0o600); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("write: %v", err)
	}
	if _, err := r.Backup(ctx, "20261208T101501Z"); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("backup: %v", err)
	}
	if err := r.Remove(ctx, backup); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("remove: %v", err)
	}
	if !bytes.Equal(fb.files[AuthorizedKeysPath].data, content) || len(fb.files) != 2 {
		t.Fatalf("files changed: %v", fb.files)
	}
	for _, c := range fb.calls {
		if strings.HasPrefix(c, "remove ") || c == "write "+backup || strings.HasPrefix(c, "write .ssh/authorized_keys.") {
			t.Fatalf("modifying call made: %v", fb.calls)
		}
	}
}

// otherUID is a UID that is not the test process's.
func otherUID() string { return strconv.Itoa(os.Getuid() + 4242) }

// checkForeignOwnerRefused runs every modifying operation against a remote
// whose login user (faked through id -u) does not own the files in home.
func checkForeignOwnerRefused(t *testing.T, r Remote, home string) {
	t.Helper()
	ctx := context.Background()
	sshDir := filepath.Join(home, ".ssh")
	ak := filepath.Join(sshDir, "authorized_keys")
	backup := ".ssh/authorized_keys.rossh-20261208T101500Z"
	content := []byte("ssh-ed25519 AAAA root-managed\r\nno newline")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ak, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, filepath.FromSlash(backup)), content, 0o644); err != nil {
		t.Fatal(err)
	}

	data, info, err := r.ReadAuthorizedKeys(ctx)
	if err != nil || !bytes.Equal(data, content) || info != (FileInfo{Exists: true, Mode: 0o644}) {
		t.Fatalf("read = %q %+v %v", data, info, err)
	}
	if err := r.WriteAuthorizedKeys(ctx, []byte("x\n"), 0o600); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("write: err = %v, want ErrForeignOwner", err)
	}
	if _, err := r.Backup(ctx, "20261208T101501Z"); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("backup: err = %v, want ErrForeignOwner", err)
	}
	if err := r.Remove(ctx, backup); !errors.Is(err, ErrForeignOwner) {
		t.Fatalf("remove: err = %v, want ErrForeignOwner", err)
	}
	if got, _ := os.ReadFile(ak); !bytes.Equal(got, content) || perm(t, ak) != 0o644 {
		t.Fatalf("authorized_keys changed: %q %o", got, perm(t, ak))
	}
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf(".ssh contains %v", names)
	}
}

func TestShellBackendForeignOwner(t *testing.T) {
	ls := newLocalShell(t)
	ls.path = toolDir(t, map[string]string{"id": "echo " + otherUID()}, scriptTools([]string{"base64"}, "id")...)
	r := &remote{b: &shellBackend{run: ls.run}}
	checkForeignOwnerRefused(t, r, ls.home)

	// A missing authorized_keys has no owner to check: it is created.
	ak := filepath.Join(ls.home, ".ssh", "authorized_keys")
	if err := os.Remove(ak); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteAuthorizedKeys(context.Background(), []byte("new\n"), 0o600); err != nil {
		t.Fatalf("write without an existing file: %v", err)
	}
	if got, _ := os.ReadFile(ak); string(got) != "new\n" {
		t.Fatalf("file = %q", got)
	}
}

func TestSFTPBackendForeignOwner(t *testing.T) {
	home := t.TempDir()
	ls := newLocalShell(t)
	ls.home = home
	ls.path = toolDir(t, map[string]string{"id": "echo " + otherUID()}, scriptTools([]string{"base64"}, "id")...)
	checkForeignOwnerRefused(t, &remote{b: &sftpBackend{c: localSFTP(t, home), exec: ls.run}}, home)
}

func TestSFTPLoginUIDFromShell(t *testing.T) {
	home := t.TempDir()
	ls := newLocalShell(t)
	ls.home = home
	b := &sftpBackend{c: localSFTP(t, home), exec: ls.run}
	uid, err := b.loginUID(context.Background())
	if err != nil || int(uid) != os.Getuid() {
		t.Fatalf("loginUID = %d %v, want %d", uid, err, os.Getuid())
	}
	if len(ls.cmds) != 1 {
		t.Fatalf("ran %d commands, want 1 (id -u)", len(ls.cmds))
	}
	if _, err := b.loginUID(context.Background()); err != nil || len(ls.cmds) != 1 {
		t.Fatalf("loginUID is not cached: %d commands, %v", len(ls.cmds), err)
	}
}

// localSFTP serves home over an in-process SFTP server and returns a
// client for it.
func localSFTP(t *testing.T, home string) *sftp.Client {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX file modes")
	}
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	srv, err := sftp.NewServer(struct {
		io.Reader
		io.WriteCloser
	}{sr, sw}, sftp.WithServerWorkingDirectory(home))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	c, err := sftp.NewClientPipe(cr, cw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.Close()
		c.Close()
	})
	return c
}

func TestSFTPBackendLocal(t *testing.T) {
	home := t.TempDir()
	c := localSFTP(t, home)
	if _, ok := c.HasExtension(posixRenameExt); !ok {
		t.Fatal("test server does not offer posix-rename")
	}
	exerciseRemote(t, &remote{b: &sftpBackend{c: c}}, home)
}

// withoutPosixRename makes the in-process SFTP servers started afterwards
// omit posix-rename, until the test ends. It changes pkg/sftp's global
// extension list, so tests that use it must never call t.Parallel.
func withoutPosixRename(t *testing.T) {
	t.Helper()
	if err := sftp.SetSFTPExtensions(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sftp.SetSFTPExtensions("hardlink@openssh.com", "posix-rename@openssh.com", "statvfs@openssh.com"); err != nil {
			t.Error(err)
		}
	})
}

// Mutates pkg/sftp's global extension list: never run with t.Parallel.
func TestSFTPBackendWithoutPosixRenameUsesShell(t *testing.T) {
	withoutPosixRename(t)
	home := t.TempDir()
	c := localSFTP(t, home)
	if _, ok := c.HasExtension(posixRenameExt); ok {
		t.Fatal("test server still offers posix-rename")
	}
	ls := newLocalShell(t)
	ls.home = home
	exerciseRemote(t, &remote{b: &sftpBackend{c: c, exec: ls.run}}, home)
	var mv int
	for _, cmd := range ls.cmds {
		if strings.Contains(cmd, `mv -f "$t" "$p"`) {
			mv++
		}
	}
	if mv == 0 {
		t.Fatal("no replacement went through mv")
	}
	checkScripts(t, ls.cmds)
}

// Mutates pkg/sftp's global extension list: never run with t.Parallel.
func TestSFTPBackendWithoutPosixRenameOrShell(t *testing.T) {
	withoutPosixRename(t)
	noShell := func(context.Context, string, []byte) ([]byte, []byte, error) {
		return nil, []byte("exec request refused"), errors.New("ssh: command failed")
	}
	for name, run := range map[string]runFunc{"no exec": nil, "exec refused": noShell} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			sshDir := filepath.Join(home, ".ssh")
			ak := filepath.Join(sshDir, "authorized_keys")
			original := []byte("ssh-ed25519 AAAA original\r\nno newline")
			if err := os.Mkdir(sshDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ak, original, 0o600); err != nil {
				t.Fatal(err)
			}
			r := &remote{b: &sftpBackend{c: localSFTP(t, home), exec: run}}
			err := r.WriteAuthorizedKeys(context.Background(), []byte("replacement\n"), 0o600)
			if !errors.Is(err, ErrAtomicReplaceUnsupported) {
				t.Fatalf("err = %v, want ErrAtomicReplaceUnsupported", err)
			}
			if got, _ := os.ReadFile(ak); !bytes.Equal(got, original) {
				t.Fatalf("authorized_keys = %q, want the original", got)
			}
			entries, _ := os.ReadDir(sshDir)
			if len(entries) != 1 {
				t.Fatalf(".ssh has %d entries, want only authorized_keys", len(entries))
			}
			// Creating a file that does not exist yet needs no replacement.
			if _, err := r.Backup(context.Background(), "20261208T101500Z"); err != nil {
				t.Fatalf("backup: %v", err)
			}
		})
	}
}

// TestSFTPCancelStalledServer uses a server that completes the SFTP
// handshake and then never answers, like a connection that has gone dead.
func TestSFTPCancelStalledServer(t *testing.T) {
	cr, sw := io.Pipe()
	sr, cw := io.Pipe()
	go func() {
		// Read SSH_FXP_INIT, answer SSH_FXP_VERSION 3, then swallow
		// every request.
		var init [9]byte
		if _, err := io.ReadFull(sr, init[:]); err != nil {
			return
		}
		if _, err := sw.Write([]byte{0, 0, 0, 5, 2, 0, 0, 0, 3}); err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, sr)
	}()
	c, err := sftp.NewClientPipe(cr, cw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		sw.Close()
		c.Close()
	})
	r := &remote{b: &sftpBackend{c: c}}

	for name, call := range map[string]func(context.Context) error{
		"ping": r.Ping,
		"read": func(ctx context.Context) error { _, _, err := r.ReadAuthorizedKeys(ctx); return err },
		"write": func(ctx context.Context) error {
			return r.WriteAuthorizedKeys(ctx, []byte("k\n"), 0o600)
		},
		"backup": func(ctx context.Context) error { _, err := r.Backup(ctx, "20261208T101500Z"); return err },
		"remove": func(ctx context.Context) error {
			return r.Remove(ctx, ".ssh/authorized_keys.rossh-20261208T101500Z")
		},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		err := call(ctx)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: err = %v, want context.DeadlineExceeded", name, err)
		}
	}
}

// gatedSFTP is localSFTP with a gate between client and server: while the
// gate is closed, requests of the held packet type wait, as on a slow
// server. release opens the gate.
func gatedSFTP(t *testing.T, home string, held byte) (c *sftp.Client, release func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX file modes")
	}
	sr, cw := io.Pipe() // client -> proxy
	pr, pw := io.Pipe() // proxy -> server
	cr, sw := io.Pipe() // server -> client
	srv, err := sftp.NewServer(struct {
		io.Reader
		io.WriteCloser
	}{pr, sw}, sftp.WithServerWorkingDirectory(home))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	gate := make(chan struct{})
	var once sync.Once
	go func() {
		defer pw.Close()
		for {
			var hdr [5]byte
			if _, err := io.ReadFull(sr, hdr[:]); err != nil {
				return
			}
			n := int(hdr[0])<<24 | int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
			body := make([]byte, n-1)
			if _, err := io.ReadFull(sr, body); err != nil {
				return
			}
			if hdr[4] == held {
				<-gate
			}
			if _, err := pw.Write(append(hdr[:], body...)); err != nil {
				return
			}
		}
	}()
	c, err = sftp.NewClientPipe(cr, cw)
	if err != nil {
		t.Fatal(err)
	}
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(func() {
		release()
		srv.Close()
		c.Close()
	})
	return c, release
}

// A write abandoned while the server holds its final rename reports the
// rename's real outcome later through PendingWriteError.Wait.
func TestSFTPWriteAbandonedDuringCommitReportsOutcome(t *testing.T) {
	const (
		fxpOpen     = 3
		fxpExtended = 200 // posix-rename
	)
	for _, tc := range []struct {
		name     string
		held     byte
		replaced bool
	}{
		{"during the rename", fxpExtended, true},
		{"before the rename", fxpOpen, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			ak := filepath.Join(home, ".ssh", "authorized_keys")
			if err := os.MkdirAll(filepath.Dir(ak), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(ak, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			c, release := gatedSFTP(t, home, tc.held)
			r := &remote{b: &sftpBackend{c: c}}

			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			err := r.WriteAuthorizedKeys(ctx, []byte("new\n"), 0o600)
			cancel()
			var pe *PendingWriteError
			if !errors.As(err, &pe) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want a PendingWriteError wrapping DeadlineExceeded", err)
			}
			if tc.replaced {
				short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				if _, known := pe.Wait(short); known {
					t.Error("outcome known while the server still holds the rename")
				}
				cancel()
			}
			release()
			wctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			replaced, known := pe.Wait(wctx)
			if !known || replaced != tc.replaced {
				t.Fatalf("Wait = (%v, %v), want (%v, true)", replaced, known, tc.replaced)
			}
			want := map[bool]string{true: "new\n", false: "old\n"}[tc.replaced]
			if got, _ := os.ReadFile(ak); string(got) != want {
				t.Fatalf("authorized_keys = %q, want %q", got, want)
			}
		})
	}
}
