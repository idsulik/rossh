package hostkeys

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

var remoteAddr = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 22}

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func writeFile(t *testing.T, path string, lines ...string) {
	t.Helper()
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// countingPrompt returns a PromptFunc that answers trust and counts calls.
func countingPrompt(trust bool, calls *int) PromptFunc {
	return func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		*calls++
		return trust, nil
	}
}

func failingPrompt(t *testing.T) PromptFunc {
	return func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		t.Errorf("unexpected prompt for %s", host)
		return false, nil
	}
}

func TestKnownHostAccepted(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file,
		"# comment",
		knownhosts.Line([]string{"other.example"}, newKey(t)),
		knownhosts.Line([]string{"example.com"}, key),
	)

	v := &Verifier{Files: []string{file}, Prompt: failingPrompt(t)}
	if err := v.Callback(context.Background())("example.com:22", remoteAddr, key); err != nil {
		t.Fatalf("known host rejected: %v", err)
	}
}

func TestKnownHostInLaterFileAccepted(t *testing.T) {
	key := newKey(t)
	dir := t.TempDir()
	first := filepath.Join(dir, "missing_known_hosts")
	second := filepath.Join(dir, "known_hosts2")
	writeFile(t, second, knownhosts.Line([]string{"example.com"}, key))

	v := &Verifier{Files: []string{first, second}, Prompt: failingPrompt(t)}
	if err := v.Callback(context.Background())("example.com:22", remoteAddr, key); err != nil {
		t.Fatalf("host known in second file rejected: %v", err)
	}
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("first file should not have been created: %v", err)
	}
}

func TestUnknownHostPromptsAndAppends(t *testing.T) {
	key := newKey(t)
	// The file and its directory do not exist yet.
	file := filepath.Join(t.TempDir(), "ssh", "known_hosts")

	var calls int
	var gotHost string
	var gotKey ssh.PublicKey
	v := &Verifier{Files: []string{file}, Prompt: func(ctx context.Context, host string, k ssh.PublicKey) (bool, error) {
		calls++
		gotHost, gotKey = host, k
		return true, nil
	}}
	cb := v.Callback(context.Background())

	if err := cb("example.com:22", remoteAddr, key); err != nil {
		t.Fatalf("trusted host: %v", err)
	}
	if calls != 1 {
		t.Fatalf("prompt calls = %d, want 1", calls)
	}
	if gotHost != "example.com" {
		t.Errorf("prompt host = %q, want %q", gotHost, "example.com")
	}
	if gotKey == nil || !bytes.Equal(gotKey.Marshal(), key.Marshal()) {
		t.Errorf("prompt received a different key")
	}

	data := readFile(t, file)
	want := knownhosts.Line([]string{"example.com"}, key) + "\n"
	if string(data) != want {
		t.Fatalf("known_hosts = %q, want %q", data, want)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("known_hosts mode = %v, want 0600", fi.Mode().Perm())
		}
		di, err := os.Stat(filepath.Dir(file))
		if err != nil {
			t.Fatal(err)
		}
		if di.Mode().Perm() != 0o700 {
			t.Errorf("directory mode = %v, want 0700", di.Mode().Perm())
		}
	}

	if err := cb("example.com:22", remoteAddr, key); err != nil {
		t.Fatalf("second connection: %v", err)
	}
	if calls != 1 {
		t.Fatalf("second connection prompted again (calls = %d)", calls)
	}
}

func TestAppendAddsMissingNewline(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	existing := knownhosts.Line([]string{"other.example"}, newKey(t)) // no trailing newline
	if err := os.WriteFile(file, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(true, &calls)}
	if err := v.Callback(context.Background())("example.com:22", remoteAddr, key); err != nil {
		t.Fatal(err)
	}
	want := existing + "\n" + knownhosts.Line([]string{"example.com"}, key) + "\n"
	if got := string(readFile(t, file)); got != want {
		t.Fatalf("known_hosts = %q, want %q", got, want)
	}
}

func TestUnknownHostRejected(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, knownhosts.Line([]string{"other.example"}, newKey(t)))
	before := readFile(t, file)

	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(false, &calls)}
	err := v.Callback(context.Background())("example.com:22", remoteAddr, newKey(t))
	if !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("got %v, want ErrHostKeyRejected", err)
	}
	if calls != 1 {
		t.Fatalf("prompt calls = %d, want 1", calls)
	}
	if !bytes.Equal(readFile(t, file), before) {
		t.Fatal("known_hosts changed after the user rejected the key")
	}
}

func TestUnknownHostWithoutPromptRejected(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	v := &Verifier{Files: []string{file}}
	err := v.Callback(context.Background())("example.com:22", remoteAddr, newKey(t))
	if !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("got %v, want ErrHostKeyRejected", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("known_hosts should not exist: %v", err)
	}
}

func TestPromptErrorIsReturned(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	boom := errors.New("dialog closed")
	v := &Verifier{Files: []string{file}, Prompt: func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
		return true, boom
	}}
	err := v.Callback(context.Background())("example.com:22", remoteAddr, newKey(t))
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want the prompt error", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("known_hosts should not exist: %v", err)
	}
}

func TestMismatchIsHardStop(t *testing.T) {
	known := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, knownhosts.Line([]string{"example.com"}, known))
	before := readFile(t, file)

	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(true, &calls)}
	err := v.Callback(context.Background())("example.com:22", remoteAddr, newKey(t))
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
	if calls != 0 {
		t.Fatalf("prompt was called %d times on a mismatch", calls)
	}
	if !bytes.Equal(readFile(t, file), before) {
		t.Fatal("known_hosts changed on a mismatch")
	}
	if !strings.Contains(err.Error(), file) {
		t.Errorf("mismatch error should name the known_hosts file: %v", err)
	}
}

func TestRevokedKeyIsHardStop(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, "@revoked * "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))

	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(true, &calls)}
	if err := v.Callback(context.Background())("example.com:22", remoteAddr, key); err == nil {
		t.Fatal("revoked key accepted")
	}
	if calls != 0 {
		t.Fatalf("prompt was called %d times for a revoked key", calls)
	}
}

func TestNonStandardPortEntry(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, "[example.com]:2222 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))))

	v := &Verifier{Files: []string{file}, Prompt: failingPrompt(t)}
	if err := v.Callback(context.Background())("example.com:2222", remoteAddr, key); err != nil {
		t.Fatalf("[host]:port entry not honored: %v", err)
	}

	// The same host on port 22 is a different known_hosts entry.
	var calls int
	v = &Verifier{Files: []string{file}, Prompt: countingPrompt(false, &calls)}
	if err := v.Callback(context.Background())("example.com:22", remoteAddr, key); !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("port 22: got %v, want ErrHostKeyRejected", err)
	}

	// Appending for a non-standard port uses the bracketed form.
	other := newKey(t)
	var gotHost string
	v = &Verifier{Files: []string{file}, Prompt: func(ctx context.Context, host string, k ssh.PublicKey) (bool, error) {
		gotHost = host
		return true, nil
	}}
	if err := v.Callback(context.Background())("other.example:2200", remoteAddr, other); err != nil {
		t.Fatal(err)
	}
	if gotHost != "[other.example]:2200" {
		t.Errorf("prompt host = %q, want %q", gotHost, "[other.example]:2200")
	}
	if !strings.Contains(string(readFile(t, file)), "\n[other.example]:2200 "+other.Type()+" ") {
		t.Fatalf("appended entry not in [host]:port form:\n%s", readFile(t, file))
	}
}

func TestAppendHashedWhenFileHashed(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	hashed := knownhosts.HashHostname("other.example")
	writeFile(t, file, knownhosts.Line([]string{hashed}, newKey(t)))

	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(true, &calls)}
	cb := v.Callback(context.Background())
	if err := cb("example.com:22", remoteAddr, key); err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(readFile(t, file))), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %q", lines)
	}
	if !strings.HasPrefix(lines[1], "|1|") {
		t.Fatalf("appended entry is not hashed: %q", lines[1])
	}
	if strings.Contains(lines[1], "example.com") {
		t.Fatalf("appended entry leaks the hostname: %q", lines[1])
	}

	if err := cb("example.com:22", remoteAddr, key); err != nil {
		t.Fatalf("hashed entry not honored: %v", err)
	}
	if calls != 1 {
		t.Fatalf("prompt calls = %d, want 1", calls)
	}
}

func TestAppendPlainWhenFileNotHashed(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, knownhosts.Line([]string{"other.example"}, newKey(t)))

	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(true, &calls)}
	if err := v.Callback(context.Background())("example.com:22", remoteAddr, key); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readFile(t, file)), "\nexample.com "+key.Type()+" ") {
		t.Fatalf("appended entry should be plain:\n%s", readFile(t, file))
	}
}

func TestNonTCPRemoteAddress(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, knownhosts.Line([]string{"example.com"}, key))

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	v := &Verifier{Files: []string{file}, Prompt: failingPrompt(t)}
	if err := v.Callback(context.Background())("example.com:22", c1.RemoteAddr(), key); err != nil {
		t.Fatalf("non-TCP remote address: %v", err)
	}
}

func TestHostKeyAlgorithms(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file,
		knownhosts.Line([]string{"example.com"}, rsaKey),
		knownhosts.Line([]string{"example.com"}, newKey(t)),
		knownhosts.Line([]string{"[example.com]:2222"}, newKey(t)),
	)
	v := &Verifier{Files: []string{file}}

	got := v.HostKeyAlgorithms("example.com:22")
	want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA, ssh.KeyAlgoED25519}
	if !slices.Equal(got, want) {
		t.Fatalf("HostKeyAlgorithms = %q, want %q", got, want)
	}
	if got := v.HostKeyAlgorithms("example.com:2222"); !slices.Equal(got, []string{ssh.KeyAlgoED25519}) {
		t.Fatalf("port 2222: %q", got)
	}
	if got := v.HostKeyAlgorithms("unknown.example:22"); got != nil {
		t.Fatalf("unknown host: %q, want nil", got)
	}
}

func TestCertAuthorityLinesIgnored(t *testing.T) {
	ca := newKey(t)
	hostKey := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	caLine := "@cert-authority *.corp.example " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca)))
	writeFile(t, file, caLine)

	v := &Verifier{Files: []string{file}}
	if got := v.HostKeyAlgorithms("srv.corp.example:22"); got != nil {
		t.Fatalf("HostKeyAlgorithms = %q for a host covered only by a CA line, want nil", got)
	}

	// A CA-only host is unknown: the user is asked, not told it is a mismatch.
	var calls int
	v.Prompt = countingPrompt(false, &calls)
	err := v.Callback(context.Background())("srv.corp.example:22", remoteAddr, hostKey)
	if !errors.Is(err, ErrHostKeyRejected) {
		t.Fatalf("got %v, want ErrHostKeyRejected after a prompt", err)
	}
	if calls != 1 {
		t.Fatalf("prompt calls = %d, want 1", calls)
	}

	// The CA key itself is not a trusted host key either.
	calls = 0
	if err := v.Callback(context.Background())("srv.corp.example:22", remoteAddr, ca); !errors.Is(err, ErrHostKeyRejected) || calls != 1 {
		t.Fatalf("CA key as host key: err %v, prompts %d; want a prompt", err, calls)
	}

	// With a plain entry as well, only the plain entry decides.
	writeFile(t, file, caLine, knownhosts.Line([]string{"srv.corp.example"}, hostKey))
	v.Prompt = failingPrompt(t)
	if err := v.Callback(context.Background())("srv.corp.example:22", remoteAddr, hostKey); err != nil {
		t.Fatalf("plain entry next to a CA line: %v", err)
	}
	if got := v.HostKeyAlgorithms("srv.corp.example:22"); !slices.Equal(got, []string{ssh.KeyAlgoED25519}) {
		t.Fatalf("HostKeyAlgorithms = %q", got)
	}
	err = v.Callback(context.Background())("srv.corp.example:22", remoteAddr, newKey(t))
	if !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
	if strings.Contains(err.Error(), ssh.FingerprintSHA256(ca)) {
		t.Errorf("mismatch error lists the CA key: %v", err)
	}
}

func TestRevokedHonoredNextToCertAuthority(t *testing.T) {
	key := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file,
		"@cert-authority * "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(newKey(t)))),
		"@revoked * "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
	)
	var calls int
	v := &Verifier{Files: []string{file}, Prompt: countingPrompt(true, &calls)}
	if err := v.Callback(context.Background())("srv.corp.example:22", remoteAddr, key); err == nil {
		t.Fatal("revoked key accepted")
	}
	if calls != 0 {
		t.Fatalf("prompted %d times for a revoked key", calls)
	}
}

func TestGlobalFilesConsultedButNeverWritten(t *testing.T) {
	key := newKey(t)
	dir := t.TempDir()
	user := filepath.Join(dir, "known_hosts")
	global := filepath.Join(dir, "ssh_known_hosts")
	writeFile(t, global, knownhosts.Line([]string{"example.com"}, key))
	globalBefore := readFile(t, global)

	v := &Verifier{Files: []string{user}, GlobalFiles: []string{global}, Prompt: failingPrompt(t)}
	cb := v.Callback(context.Background())
	if err := cb("example.com:22", remoteAddr, key); err != nil {
		t.Fatalf("host in the global file: %v", err)
	}
	if err := cb("example.com:22", remoteAddr, newKey(t)); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch from the global file", err)
	}

	var calls int
	v.Prompt = countingPrompt(true, &calls)
	other := newKey(t)
	if err := v.Callback(context.Background())("other.example:22", remoteAddr, other); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readFile(t, global), globalBefore) {
		t.Fatal("global known_hosts file was written")
	}
	if want := knownhosts.Line([]string{"other.example"}, other) + "\n"; string(readFile(t, user)) != want {
		t.Fatalf("user known_hosts = %q, want %q", readFile(t, user), want)
	}
}

func TestHoldWrapsWaitAndPrompt(t *testing.T) {
	known := newKey(t)
	file := filepath.Join(t.TempDir(), "known_hosts")
	writeFile(t, file, knownhosts.Line([]string{"known.example"}, known))

	var events []string
	v := &Verifier{
		Files: []string{file},
		Hold: func() (func(), error) {
			events = append(events, "hold")
			return func() { events = append(events, "release") }, nil
		},
		Prompt: func(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
			events = append(events, "prompt")
			return true, nil
		},
	}
	cb := v.Callback(context.Background())

	if err := cb("known.example:22", remoteAddr, known); err != nil {
		t.Fatal(err)
	}
	if err := cb("known.example:22", remoteAddr, newKey(t)); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("got %v, want ErrHostKeyMismatch", err)
	}
	if len(events) != 0 {
		t.Fatalf("Hold or Prompt used for a known host or a mismatch: %q", events)
	}

	if err := cb("new.example:22", remoteAddr, newKey(t)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(events, []string{"hold", "prompt", "release"}) {
		t.Fatalf("events = %q, want hold, prompt, release", events)
	}
}

func TestHoldErrorSkipsPrompt(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	dead := errors.New("connection timed out")
	v := &Verifier{
		Files:  []string{file},
		Hold:   func() (func(), error) { return nil, dead },
		Prompt: failingPrompt(t),
	}
	err := v.Callback(context.Background())("example.com:22", remoteAddr, newKey(t))
	if !errors.Is(err, dead) {
		t.Fatalf("got %v, want the Hold error", err)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("known_hosts written: %v", err)
	}
}
