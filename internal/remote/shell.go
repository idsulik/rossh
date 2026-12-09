package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// runFunc runs cmd on the server, as an SSH exec request does: the user's
// login shell interprets cmd, with stdin as its standard input. A non-nil
// error reports a failure to run or a non-zero exit status.
type runFunc func(ctx context.Context, cmd string, stdin []byte) (stdout, stderr []byte, err error)

// shellBackend implements backend with POSIX sh scripts, for servers
// without SFTP.
//
// Each operation is a single exec request of the form sh -c '<script>'.
// The script is one line made only of fixed text and validated values, and
// contains no single quotes, backslashes, exclamation marks or newlines, so
// it reaches sh unchanged whatever the login shell is (sh, bash, zsh, csh,
// tcsh or fish). Its reply is printed between __ROSSH_BEGIN_<nonce>__ and
// __ROSSH_END_<nonce>__ markers, with a fresh random nonce per command;
// everything outside the markers (banners, MOTD, rc file output) is
// ignored. The markers are assembled at run time, so they never appear
// literally in the command line. File contents travel base64-encoded in
// both directions.
type shellBackend struct {
	run runFunc
}

// maxStderr bounds the standard error kept for error messages.
const maxStderr = 64 << 10

// sshRunner returns a runFunc that runs each command in a new session on c.
// If ctx is cancelled, the session is closed.
func sshRunner(c *ssh.Client) runFunc {
	return func(ctx context.Context, cmd string, stdin []byte) ([]byte, []byte, error) {
		sess, err := c.NewSession()
		if err != nil {
			return nil, nil, fmt.Errorf("open session: %w", err)
		}
		defer sess.Close()
		stdout := &cappedBuffer{max: 2 * maxFileSize}
		stderr := &cappedBuffer{max: maxStderr}
		sess.Stdin = bytes.NewReader(stdin)
		sess.Stdout = stdout
		sess.Stderr = stderr
		if err := sess.Start(cmd); err != nil {
			return nil, nil, fmt.Errorf("start command: %w", err)
		}
		done := make(chan error, 1)
		go func() { done <- sess.Wait() }()
		select {
		case err = <-done:
		case <-ctx.Done():
			// Do not wait for the session to end: on a stalled
			// connection it never does. The buffers are abandoned.
			_ = sess.Signal(ssh.SIGTERM)
			sess.Close()
			return nil, nil, ctx.Err()
		}
		if stdout.overflow {
			return nil, nil, errors.New("command output is too large")
		}
		return stdout.Bytes(), stderr.Bytes(), err
	}
}

// cappedBuffer keeps at most max bytes and records whether more arrived.
// It never fails a write, so the session's copy loop always completes.
type cappedBuffer struct {
	bytes.Buffer
	max      int
	overflow bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); len(p) > room {
		b.overflow = true
		if room > 0 {
			b.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// newNonce returns 32 random hex digits.
func newNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand.Read does not fail on supported platforms
	}
	return hex.EncodeToString(b[:])
}

// prelude defines the helpers every script uses:
//
//	reply TEXT   prints TEXT between the frame markers
//	fail MSG     replies "error MSG" and exits 1
//
// and moves to the login directory with a umask of 077.
func prelude(nonce string) []string {
	return []string{
		"N=" + nonce,
		`b() { printf %s%s__ __ROSSH_BEGIN_ "$N"; echo; }`,
		`e() { echo; printf %s%s__ __ROSSH_END_ "$N"; echo; }`,
		`reply() { b; printf %s "$1"; e; }`,
		`fail() { reply "error $1"; exit 1; }`,
		"umask 077",
		`cd || fail "cannot change to the home directory"`,
	}
}

// Codec selection. base64 is preferred; openssl is the fallback. Each is
// probed with a known value first, so a tool that exists but behaves
// differently (such as an old BSD base64 without -d) is never used on the
// real payload.
const (
	selectEncoder = `if [ "$(printf x | base64 2>/dev/null)" = eA== ]; then enc() { base64; }; ` +
		`elif [ "$(printf x | openssl base64 2>/dev/null)" = eA== ]; then enc() { openssl base64; }; ` +
		`else fail "neither base64 nor openssl is available"; fi`
	selectDecoder = `if [ "$(printf eA== | base64 -d 2>/dev/null)" = x ]; then dec() { base64 -d; }; ` +
		`elif [ "$(echo eA== | openssl base64 -d 2>/dev/null)" = x ]; then dec() { openssl base64 -d; }; ` +
		`else fail "neither base64 nor openssl is available"; fi`
)

// Ownership checks. loginUID sets u to the login user's UID; checkOwnerOf
// replies "foreign <owner> <login>" and stops unless the file named by the
// given variable is missing or owned by u. ls -n prints numeric owners and
// does not follow a symlink.
const loginUID = `u=$(id -u) || fail "cannot determine the login user"; [ -n "$u" ] || fail "cannot determine the login user"`

func checkOwnerOf(v string) string {
	return `if [ -e "$` + v + `" ] || [ -L "$` + v + `" ]; then o=$(ls -ldn "$` + v + `" | tr -s " " | cut -d " " -f3); ` +
		`[ "$o" = "$u" ] || { reply "foreign $o $u"; exit 0; }; fi`
}

// unsafeScriptChars must not appear in a script; see shellBackend.
const unsafeScriptChars = "'\\!\n\r"

// exec runs a script built from body and returns the reply's first line
// (the status) and the rest (the payload). A reply of "error MSG" becomes
// an error.
func (s *shellBackend) exec(ctx context.Context, body []string, stdin []byte) (status, payload string, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	nonce := newNonce()
	script := strings.Join(append(prelude(nonce), body...), "; ")
	if strings.ContainsAny(script, unsafeScriptChars) {
		return "", "", errors.New("internal error: unsafe character in remote script")
	}
	stdout, stderr, runErr := s.run(ctx, "sh -c '"+script+"'", stdin)
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	framed, frameErr := extractFramed(stdout, nonce)
	if frameErr == nil {
		reply := string(framed)
		status, payload, _ = strings.Cut(reply, "\n")
		if msg, ok := strings.CutPrefix(status, "error "); ok {
			return "", "", fmt.Errorf("%s%s", msg, stderrSuffix(stderr))
		}
	}
	if runErr != nil {
		return "", "", fmt.Errorf("remote command failed: %w%s", runErr, stderrSuffix(stderr))
	}
	if frameErr != nil {
		return "", "", fmt.Errorf("unexpected output from the remote shell: %w%s", frameErr, stderrSuffix(stderr))
	}
	return status, payload, nil
}

// stderrSuffix formats the end of stderr for an error message.
func stderrSuffix(stderr []byte) string {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" {
		return ""
	}
	if len(msg) > 512 {
		msg = "..." + msg[len(msg)-512:]
	}
	return " (stderr: " + msg + ")"
}

// statusError maps the status words the scripts reply with.
func statusError(status string) error {
	word, args, _ := strings.Cut(status, " ")
	switch word {
	case "foreign":
		if f := strings.Fields(args); len(f) == 2 {
			return fmt.Errorf("%w (owner UID %s, login UID %s)", ErrForeignOwner, f[0], f[1])
		}
		return ErrForeignOwner
	case "ok":
		return nil
	case "missing":
		return fs.ErrNotExist
	case "symlink":
		return ErrSymlink
	case "notregular":
		return ErrNotRegular
	case "exists":
		return fs.ErrExist
	case "notdir":
		return errors.New(".ssh exists and is not a directory")
	}
	return fmt.Errorf("unexpected reply %q from the remote shell", status)
}

// extractFramed returns what was printed between the frame markers for
// nonce. Exactly one frame must be present.
func extractFramed(out []byte, nonce string) ([]byte, error) {
	begin := []byte("__ROSSH_BEGIN_" + nonce + "__\n")
	end := []byte("\n__ROSSH_END_" + nonce + "__")
	if n := bytes.Count(out, begin); n != 1 {
		if n == 0 {
			return nil, errors.New("reply marker not found")
		}
		return nil, errors.New("more than one reply")
	}
	if bytes.Count(out, end) != 1 {
		return nil, errors.New("reply is not terminated")
	}
	i := bytes.Index(out, begin)
	rest := out[i+len(begin):]
	j := bytes.Index(rest, end)
	if j < 0 {
		return nil, errors.New("reply is not terminated")
	}
	return rest[:j], nil
}

// dq double-quotes a value that checkPath (or tempName) produced. Such
// values contain only letters, digits, '.', '_', '-' and '/'.
func dq(v string) string { return `"` + v + `"` }

func (s *shellBackend) read(ctx context.Context, p string) ([]byte, FileInfo, error) {
	if err := checkPath(p); err != nil {
		return nil, FileInfo{}, err
	}
	status, payload, err := s.exec(ctx, []string{
		"p=" + dq(p),
		"d=" + dq(dirOf(p)),
		// An existing directory that cannot be searched is an error, not
		// a missing file.
		`if [ -d "$d" ] && [ -x "$d" ]; then :; elif [ -d "$d" ]; then fail "permission denied: $d"; fi`,
		`if [ -L "$p" ]; then m=$(ls -ld "$p" | cut -c1-10); reply "symlink $m"; exit 0; fi`,
		`if [ -e "$p" ]; then :; else reply missing; exit 0; fi`,
		`if [ -f "$p" ]; then :; else reply notregular; exit 0; fi`,
		selectEncoder,
		`m=$(ls -ld "$p" | cut -c1-10)`,
		`c=$(enc < "$p") || fail "cannot read $p"`,
		`b; printf %s "ok $m"; echo; printf %s "$c"; e`,
	}, nil)
	if err != nil {
		return nil, FileInfo{}, err
	}
	word, perms, _ := strings.Cut(status, " ")
	switch word {
	case "missing":
		return nil, FileInfo{}, nil
	case "symlink":
		_, mode, err := parsePerms(perms)
		if err != nil {
			return nil, FileInfo{}, err
		}
		return nil, FileInfo{Exists: true, IsSymlink: true, Mode: mode}, nil
	case "ok":
	default:
		return nil, FileInfo{}, statusError(word)
	}
	kind, mode, err := parsePerms(perms)
	if err != nil {
		return nil, FileInfo{}, err
	}
	if kind != '-' {
		return nil, FileInfo{}, ErrNotRegular
	}
	data, err := decodeBase64(payload)
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("decode file contents: %w", err)
	}
	if len(data) > maxFileSize {
		return nil, FileInfo{}, fmt.Errorf("file is larger than %d bytes", maxFileSize)
	}
	return data, FileInfo{Exists: true, Mode: mode}, nil
}

func (s *shellBackend) write(ctx context.Context, p string, data []byte, mode fs.FileMode, replace bool) error {
	if err := checkPath(p); err != nil {
		return err
	}
	if mode&^fs.ModePerm != 0 {
		return fmt.Errorf("invalid mode %v", mode)
	}
	body := []string{
		"p=" + dq(p),
		"d=" + dq(dirOf(p)),
		"t=" + dq(tempName(p, newNonce())),
		"n=" + strconv.Itoa(len(data)),
		"m=" + fmt.Sprintf("%04o", uint32(mode)),
		selectDecoder,
		// Create the directory if missing; umask 077 makes it 0700.
		`if [ -d "$d" ]; then :; elif [ -e "$d" ] || [ -L "$d" ]; then reply notdir; exit 0; ` +
			`else mkdir "$d" || fail "cannot create $d"; chmod 700 "$d" || fail "cannot set the mode of $d"; fi`,
		`if [ -L "$p" ]; then reply symlink; exit 0; fi`,
		`if [ -e "$p" ]; then { if [ -f "$p" ]; then :; else reply notregular; exit 0; fi; }; fi`,
		loginUID,
		checkOwnerOf("p"),
	}
	if !replace {
		body = append(body, `if [ -e "$p" ]; then reply exists; exit 0; fi`)
	}
	body = append(body,
		`cleanup() { rm -f "$t"; }`,
		"trap cleanup EXIT",
		`trap "exit 1" HUP INT TERM PIPE`,
		// noclobber: never write into a file that already exists.
		"set -C",
		`dec > "$t" || fail "cannot write $t"`,
		"set +C",
		`s=$(wc -c < "$t" | tr -d " ")`,
		`[ "$s" = "$n" ] || fail "wrote $s of $n bytes to $t"`,
		`chmod "$m" "$t" || fail "cannot set the mode of $t"`,
		// Flush to disk where sync accepts a file; elsewhere it flushes
		// everything or is skipped.
		`sync "$t" 2>/dev/null || :`,
	)
	if !replace {
		body = append(body, `if [ -e "$p" ] || [ -L "$p" ]; then reply exists; exit 0; fi`)
	}
	body = append(body,
		// Same directory, so mv is a rename(2): atomic replacement.
		`mv -f "$t" "$p" || fail "cannot rename $t to $p"`,
		"reply ok",
	)
	status, _, err := s.exec(ctx, body, encodeBase64(data))
	if err != nil {
		return err
	}
	return statusError(status)
}

func (s *shellBackend) remove(ctx context.Context, p string) error {
	if err := checkPath(p); err != nil {
		return err
	}
	status, _, err := s.exec(ctx, []string{
		"p=" + dq(p),
		`if [ -L "$p" ]; then reply symlink; exit 0; fi`,
		`if [ -e "$p" ]; then :; else reply missing; exit 0; fi`,
		`if [ -f "$p" ]; then :; else reply notregular; exit 0; fi`,
		loginUID,
		checkOwnerOf("p"),
		`rm -f "$p" || fail "cannot remove $p"`,
		"reply ok",
	}, nil)
	if err != nil {
		return err
	}
	return statusError(status)
}

func (s *shellBackend) checkOwner(ctx context.Context, p string) error {
	if err := checkPath(p); err != nil {
		return err
	}
	status, _, err := s.exec(ctx, []string{
		"p=" + dq(p),
		loginUID,
		checkOwnerOf("p"),
		"reply ok",
	}, nil)
	if err != nil {
		return err
	}
	return statusError(status)
}

// uid returns the login user's UID.
func (s *shellBackend) uid(ctx context.Context) (int, error) {
	status, _, err := s.exec(ctx, []string{loginUID, `reply "ok $u"`}, nil)
	if err != nil {
		return 0, err
	}
	word, arg, _ := strings.Cut(status, " ")
	n, convErr := strconv.Atoi(arg)
	if word != "ok" || convErr != nil || n < 0 {
		return 0, fmt.Errorf("unexpected reply %q to id -u", status)
	}
	return n, nil
}

// rename moves the temporary file tmp, written by another transport, over
// p with a single mv in the same directory, which is an atomic rename(2).
// It applies the same symlink, regular-file and owner guards as write.
func (s *shellBackend) rename(ctx context.Context, tmp, p string) error {
	if err := checkPath(p); err != nil {
		return err
	}
	if !tempPathRe.MatchString(tmp) {
		return fmt.Errorf("unsupported temporary path %q", tmp)
	}
	status, _, err := s.exec(ctx, []string{
		"t=" + dq(tmp),
		"p=" + dq(p),
		`if [ -L "$t" ]; then fail "temporary file $t is a symlink"; fi`,
		`if [ -f "$t" ]; then :; else fail "temporary file $t is missing"; fi`,
		`if [ -L "$p" ]; then reply symlink; exit 0; fi`,
		`if [ -e "$p" ]; then { if [ -f "$p" ]; then :; else reply notregular; exit 0; fi; }; fi`,
		loginUID,
		checkOwnerOf("t"),
		checkOwnerOf("p"),
		`mv -f "$t" "$p" || fail "cannot rename $t to $p"`,
		"reply ok",
	}, nil)
	if err != nil {
		return err
	}
	return statusError(status)
}

func (s *shellBackend) ping(ctx context.Context) error {
	status, _, err := s.exec(ctx, []string{"reply ok"}, nil)
	if err != nil {
		return err
	}
	return statusError(status)
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return "."
}

// encodeBase64 encodes data in lines of 64 characters, each ending in a
// newline, which every base64 decoder accepts (openssl requires it).
func encodeBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	var b bytes.Buffer
	for len(enc) > 0 {
		n := min(64, len(enc))
		b.WriteString(enc[:n])
		b.WriteByte('\n')
		enc = enc[n:]
	}
	return b.Bytes()
}

// decodeBase64 decodes base64 output of any line length.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, s)
	return base64.StdEncoding.DecodeString(s)
}

// parsePerms parses the mode column of ls -l, such as "-rw-r--r--". The
// optional eleventh character (".", "+" or "@") marks security contexts,
// ACLs or extended attributes and is ignored. It returns the file type
// character and the permission bits.
func parsePerms(s string) (kind byte, mode fs.FileMode, err error) {
	if len(s) == 11 && strings.IndexByte(".+@", s[10]) >= 0 {
		s = s[:10]
	}
	if len(s) != 10 || strings.IndexByte("-dlcbps", s[0]) < 0 {
		return 0, 0, fmt.Errorf("unexpected file mode %q", s)
	}
	execChars := [3]string{"xsS", "xsS", "xtT"}
	for i := 0; i < 3; i++ {
		r, w, x := s[1+3*i], s[2+3*i], s[3+3*i]
		shift := uint(6 - 3*i)
		switch r {
		case 'r':
			mode |= 4 << shift
		case '-':
		default:
			return 0, 0, fmt.Errorf("unexpected file mode %q", s)
		}
		switch w {
		case 'w':
			mode |= 2 << shift
		case '-':
		default:
			return 0, 0, fmt.Errorf("unexpected file mode %q", s)
		}
		switch {
		case x == '-':
		case strings.IndexByte(execChars[i], x) >= 0:
			// 'x', 's' and 't' include execute; 'S' and 'T' do not.
			if x != 'S' && x != 'T' {
				mode |= 1 << shift
			}
		default:
			return 0, 0, fmt.Errorf("unexpected file mode %q", s)
		}
	}
	return s[0], mode, nil
}
