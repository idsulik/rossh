package rotation

import (
	"context"
	"crypto/dsa" //nolint:staticcheck // DSA keys must be recognised to be refused.
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
)

// grantKey is a key of someone else (Bob) to grant.
func grantKey(t *testing.T, comment string) (line, fp string) {
	t.Helper()
	line = otherKeyLine(t, comment)
	return line, lineFP(t, line)
}

// pubOnly returns "<algorithm> <base64>" of an authorized_keys line.
func pubOnly(line string) string {
	f := strings.Fields(line)
	return f[0] + " " + f[1]
}

func (h *harness) grantRequest(lines []string, hostIDs ...string) GrantRequest {
	if len(hostIDs) == 0 {
		for _, host := range h.hosts {
			hostIDs = append(hostIDs, host.ID)
		}
	}
	req := GrantRequest{HostIDs: hostIDs, Label: "Bob, OPS-77", Source: GrantSourcePaste}
	for _, l := range lines {
		req.Keys = append(req.Keys, GrantKeyInput{PublicKey: l, Comment: "bob@laptop"})
	}
	return req
}

func (h *harness) setVersion(id, version string) {
	h.net.with(func() { h.net.servers[id].version = version })
}

func (h *harness) jobFiles() []string {
	h.t.Helper()
	entries, err := os.ReadDir(h.store.Dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		h.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// Exactly one line is appended per host, and every other byte stays as it
// was, whatever the file's line endings and final newline.
func TestGrantAppendsExactlyOneLineKeepingEveryByte(t *testing.T) {
	h := newRemoveHarness(t, "config:lf", "config:crlf", "config:noeol", "config:crlf-noeol")
	bob, bobFP := grantKey(t, "bob@old-comment")
	lf := h.defaultFile()
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	noeol := strings.TrimSuffix(lf, "\n")
	crlfNoEOL := strings.TrimSuffix(crlf, "\r\n")
	h.setData("config:lf", lf)
	h.setData("config:crlf", crlf)
	h.setData("config:noeol", noeol)
	h.setData("config:crlf-noeol", crlfNoEOL)
	var only onlyKeys
	h.net.onConnect = only.hook(nil)

	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	if job.Kind != JobKindGrant || job.State != JobCompleted || job.Grant == nil {
		t.Fatalf("job kind %q state %s grant %+v", job.Kind, job.State, job.Grant)
	}
	want := pubOnly(bob) + " bob@laptop"
	if len(job.Grant.Keys) != 1 || job.Grant.Keys[0].Line != want || job.Grant.Keys[0].Fingerprint != bobFP || job.Grant.Label != "Bob, OPS-77" {
		t.Fatalf("grant record %+v", job.Grant)
	}
	for id, wantFile := range map[string]string{
		"config:lf":         lf + want + "\n",
		"config:crlf":       crlf + want + "\r\n",
		"config:noeol":      noeol + "\n" + want,
		"config:crlf-noeol": crlfNoEOL + "\r\n" + want,
	} {
		hj := hostJob(t, job, id)
		if hj.State != HostDone || hj.Error != "" {
			t.Fatalf("%s: state %s error %q", id, hj.State, hj.Error)
		}
		if got := h.data(id); got != wantFile {
			t.Errorf("%s: file =\n%q\nwant\n%q", id, got, wantFile)
		}
		s := h.server(id)
		if len(s.writes) != 1 || len(s.backups) != 1 || hj.BackupPath == "" {
			t.Errorf("%s: %d writes, %d backups, backup path %q", id, len(s.writes), len(s.backups), hj.BackupPath)
		}
		if !reflect.DeepEqual(hj.GrantLines, []string{want}) || hj.ServerVersion != fakeDefaultVersion {
			t.Errorf("%s: grant lines %q, version %q", id, hj.GrantLines, hj.ServerVersion)
		}
	}
	// Each host was verified with a fresh login with the user's own key.
	for _, fp := range only.get() {
		if fp != h.oldFP() {
			t.Errorf("verification login with %s, want the user's key %s", fp, h.oldFP())
		}
	}
	if len(only.get()) != 4 {
		t.Errorf("%d verification logins, want 4", len(only.get()))
	}
}

func TestGrantSeveralKeysAppendsOneLineEach(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	bob, _ := grantKey(t, "")
	carol, _ := grantKey(t, "")
	orig := h.data("config:a")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob, carol}))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostDone || len(hj.GrantLines) != 2 {
		t.Fatalf("host %+v", hj)
	}
	want := orig + pubOnly(bob) + " bob@laptop\n" + pubOnly(carol) + " bob@laptop\n"
	if got := h.data("config:a"); got != want {
		t.Errorf("file =\n%q\nwant\n%q", got, want)
	}
	if n := len(h.server("config:a").writes); n != 1 {
		t.Errorf("%d writes, want 1", n)
	}
}

func TestGrantAlreadyPresentSameOptionsWritesNothing(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	bob, bobFP := grantKey(t, "bob@desk")
	// The same key (type and blob) with another comment counts as present.
	h.setData("config:a", h.defaultFile()+bob+"\n")
	orig := h.data("config:a")

	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	a := hostJob(t, job, "config:a")
	if a.State != HostAlreadyPresent || a.Error != "" || len(a.GrantLines) != 0 || !reflect.DeepEqual(a.GrantPresent, []string{bobFP}) {
		t.Fatalf("a: %+v", a)
	}
	if got := h.data("config:a"); got != orig {
		t.Errorf("file changed:\n%q", got)
	}
	if s := h.server("config:a"); s.writeCalls != 0 || len(s.backups) != 0 {
		t.Errorf("%d writes, %d backups", s.writeCalls, len(s.backups))
	}
	if b := hostJob(t, job, "config:b"); b.State != HostDone {
		t.Errorf("b: %s %q", b.State, b.Error)
	}
}

func TestGrantAlreadyPresentDifferentOptionsWritesNothing(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	bob, bobFP := grantKey(t, "bob@desk")
	h.setData("config:a", h.defaultFile()+`no-pty `+bob+"\n")
	orig := h.data("config:a")

	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	a := hostJob(t, job, "config:a")
	if a.State != HostPresentDifferent || !strings.Contains(a.Error, bobFP) || !strings.Contains(a.Error, "other options") || len(a.GrantLines) != 0 {
		t.Fatalf("a: %+v", a)
	}
	if got := h.data("config:a"); got != orig || h.server("config:a").writeCalls != 0 {
		t.Errorf("file changed (%d writes):\n%q", h.server("config:a").writeCalls, got)
	}

	// Asking for the options the line has makes it "already present".
	req := h.grantRequest([]string{bob})
	req.Expires = "2027-01-31"
	job, err = h.engine().StartGrant(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if a := hostJob(t, job, "config:a"); a.State != HostPresentDifferent {
		t.Fatalf("with expiry: %+v", a)
	}
}

func TestGrantExpiryNeedsOpenSSH82(t *testing.T) {
	h := newRemoveHarness(t, "config:old", "config:dropbear", "config:new", "config:windows", "config:unknown")
	h.setVersion("config:old", "SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2")
	h.setVersion("config:dropbear", "SSH-2.0-dropbear_2022.83")
	h.setVersion("config:new", "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
	h.setVersion("config:windows", "SSH-2.0-OpenSSH_for_Windows_9.5")
	h.setVersion("config:unknown", "SSH-2.0-")
	bob, _ := grantKey(t, "")
	orig := h.data("config:old")
	req := h.grantRequest([]string{bob})
	req.Expires = "2027-01-31"
	req.From = "10.0.0.0/8,*.example.com,!10.0.0.13"

	job, err := h.engine().StartGrant(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	wantLine := `from="10.0.0.0/8,*.example.com,!10.0.0.13",expiry-time="20270131" ` + pubOnly(bob) + " bob@laptop"
	if job.Grant.Options != `from="10.0.0.0/8,*.example.com,!10.0.0.13",expiry-time="20270131"` || job.Grant.Expires != "2027-01-31" || job.Grant.Keys[0].Line != wantLine {
		t.Fatalf("grant %+v", job.Grant)
	}
	for _, id := range []string{"config:old", "config:dropbear", "config:unknown"} {
		hj := hostJob(t, job, id)
		if hj.State != HostSkipped || !strings.Contains(hj.Error, "server does not support expiry-time; not granted") {
			t.Errorf("%s: state %s error %q", id, hj.State, hj.Error)
		}
		s := h.server(id)
		if got := h.data(id); got != orig || s.writeCalls != 0 || len(s.backups) != 0 {
			t.Errorf("%s: touched (%d writes, %d backups):\n%q", id, s.writeCalls, len(s.backups), got)
		}
	}
	for _, id := range []string{"config:new", "config:windows"} {
		if hj := hostJob(t, job, id); hj.State != HostDone {
			t.Errorf("%s: state %s error %q", id, hj.State, hj.Error)
		}
		if got := h.data(id); got != orig+wantLine+"\n" {
			t.Errorf("%s: file =\n%q", id, got)
		}
	}

	// Without an expiry, an old server is fine.
	req.Expires = ""
	job, err = h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}, "config:old"))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:old"); hj.State != HostDone {
		t.Errorf("no expiry on old server: %s %q", hj.State, hj.Error)
	}
}

func TestOpenSSHVersion(t *testing.T) {
	for v, want := range map[string]bool{
		"SSH-2.0-OpenSSH_8.2":                     true,
		"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5": true,
		"SSH-2.0-OpenSSH_8.10":                    true,
		"SSH-2.0-OpenSSH_9.0":                     true,
		"SSH-2.0-OpenSSH_10.0":                    true,
		"SSH-2.0-OpenSSH_for_Windows_8.6":         true,
		"SSH-2.0-OpenSSH_8.1p1":                   false,
		"SSH-2.0-OpenSSH_7.9p1 Debian-10":         false,
		"SSH-2.0-dropbear_2022.83":                false,
		"SSH-2.0-OpenSSH":                         false,
		"SSH-1.99-OpenSSH_9.6":                    false,
		"SSH-2.0-Go":                              false,
		"":                                        false,
		"SSH-2.0-NotOpenSSH_9.6":                  false,
	} {
		if got := SupportsExpiryTime(v); got != want {
			t.Errorf("SupportsExpiryTime(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestGrantFromValidation(t *testing.T) {
	for _, bad := range []string{
		`10.0.0.1"`, `"10.0.0.1"`, `10.0.0.1'`, `10.0.0.1 10.0.0.2`, "10.0.0.1\n10.0.0.2", "10.0.0.1\r", "10.0.0.1\t",
		"10.0.0.1,,10.0.0.2", ",10.0.0.1", `10.0.0.1\`, "10.0.0.1;rm", "a=b", " ",
	} {
		if err := ValidateGrantFrom(bad); err == nil {
			t.Errorf("ValidateGrantFrom(%q) accepted", bad)
		}
	}
	for _, good := range []string{"10.0.0.1", "10.0.0.0/8,192.168.1.*", "!10.1.2.3,*.example.com", "2001:db8::/32", "host-1.example.com", "fe80::1%eth0"} {
		if err := ValidateGrantFrom(good); err != nil {
			t.Errorf("ValidateGrantFrom(%q): %v", good, err)
		}
	}

	// A bad from= is refused before a job exists.
	h := newRemoveHarness(t, "config:a")
	bob, _ := grantKey(t, "")
	orig := h.data("config:a")
	for _, bad := range []string{`10.0.0.1",command="/bin/sh`, "10.0.0.1 x", "10.0.0.1\nssh-ed25519 AAAA"} {
		req := h.grantRequest([]string{bob})
		req.From = bad
		if _, err := h.engine().StartGrant(context.Background(), req); err == nil {
			t.Errorf("from %q accepted", bad)
		}
	}
	if files := h.jobFiles(); len(files) != 0 {
		t.Errorf("jobs saved: %v", files)
	}
	if h.data("config:a") != orig {
		t.Error("file changed")
	}
}

func TestGrantExpiryValidation(t *testing.T) {
	now := testNow // 2026-12-08
	for _, bad := range []string{"2026-12-08", "2026-12-07", "2020-01-01", "20270131", "2027-1-31", "2027-02-30", "tomorrow"} {
		if _, err := ParseGrantExpiry(bad, now); err == nil {
			t.Errorf("ParseGrantExpiry(%q) accepted", bad)
		}
	}
	d, err := ParseGrantExpiry("2026-12-09", now)
	if err != nil || GrantOptions("", d) != `expiry-time="20261209"` {
		t.Errorf("tomorrow: %v %q", err, GrantOptions("", d))
	}
}

// A private key given as the key to grant is refused, and no part of it
// appears in the error, in the job store or on a server.
func TestGrantPrivateKeyRejectedAndNotEchoed(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	priv, _, _, err := keys.Generate(keys.KeyEd25519, 0, "secret-comment", nil)
	if err != nil {
		t.Fatal(err)
	}
	privText := string(priv)
	check := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrPrivateKey) {
			t.Fatalf("%s: err %v, want ErrPrivateKey", what, err)
		}
		for _, l := range strings.Split(privText, "\n") {
			if l = strings.TrimSpace(l); len(l) > 8 && !strings.HasPrefix(l, "-----") && strings.Contains(err.Error(), l) {
				t.Errorf("%s: error quotes the private key: %v", what, err)
			}
		}
		if strings.Contains(err.Error(), "secret-comment") {
			t.Errorf("%s: error quotes the key's comment: %v", what, err)
		}
	}
	_, err = ParseGrantKeys(privText, "")
	check("ParseGrantKeys", err)
	_, err = ParseGrantKeys("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMBPyhj1EPg0j85JnReLtP5xoOt1jZuNvlk0KbMH9gnt a@b\n"+privText, "")
	check("ParseGrantKeys mixed", err)
	_, err = h.engine().StartGrant(context.Background(), GrantRequest{
		Keys:    []GrantKeyInput{{PublicKey: privText, Comment: "x"}},
		HostIDs: []string{"config:a"},
	})
	if err == nil || !strings.Contains(err.Error(), ErrPrivateKey.Error()) {
		t.Fatalf("StartGrant: %v", err)
	}
	if strings.Contains(err.Error(), "secret-comment") || strings.Contains(err.Error(), strings.Split(privText, "\n")[1]) {
		t.Errorf("StartGrant error quotes the key: %v", err)
	}
	if files := h.jobFiles(); len(files) != 0 {
		t.Errorf("jobs saved: %v", files)
	}
	if h.server("config:a").writeCalls != 0 {
		t.Error("written")
	}
}

func TestParseGrantKeys(t *testing.T) {
	ed, edFP := grantKey(t, "bob@laptop")
	nocomment, _ := grantKey(t, "")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallPub, err := ssh.NewPublicKey(&small.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024 := append(ssh.MarshalAuthorizedKey(smallPub), []byte("small")...)
	rsa1024 = []byte(strings.Replace(string(rsa1024), "\nsmall", " small", 1))
	_, rsa2048, _, err := keys.Generate(keys.KeyRSA, 2048, "ok-rsa", nil)
	if err != nil {
		t.Fatal(err)
	}
	var dk dsa.PrivateKey
	if err := dsa.GenerateParameters(&dk.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&dk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	dsaWire := struct {
		Name       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", dk.P, dk.Q, dk.G, dk.Y}
	dsaLine := "ssh-dss " + base64.StdEncoding.EncodeToString(ssh.Marshal(dsaWire)) + " old"
	text := strings.Join([]string{
		"# my keys", "", ed, nocomment, ed, strings.TrimSpace(string(rsa1024)), strings.TrimSpace(string(rsa2048)), dsaLine, "   ",
	}, "\n")
	ks, err := ParseGrantKeys(text, "bob@github")
	if err != nil {
		t.Fatal(err)
	}
	if len(ks) != 5 {
		t.Fatalf("%d keys, want 5 (duplicate dropped): %+v", len(ks), ks)
	}
	if ks[0].Fingerprint != edFP || ks[0].Comment != "bob@laptop" || ks[0].Type != "ed25519" || ks[0].Bits != 256 || ks[0].Problem != "" || ks[0].PublicKey != pubOnly(ed) {
		t.Errorf("ed25519: %+v", ks[0])
	}
	if ks[1].Comment != "bob@github" {
		t.Errorf("default comment: %+v", ks[1])
	}
	if !strings.Contains(ks[2].Problem, "2048") || ks[2].Bits != 1024 {
		t.Errorf("rsa 1024: %+v", ks[2])
	}
	if ks[3].Problem != "" || ks[3].Bits != 2048 {
		t.Errorf("rsa 2048: %+v", ks[3])
	}
	if !strings.Contains(ks[4].Problem, "DSA") || ks[4].Type != "dsa" || ks[4].Bits != 1024 || ks[4].Comment != "old" || !strings.HasPrefix(ks[4].Fingerprint, "SHA256:") {
		t.Errorf("dsa: %+v", ks[4])
	}

	for name, bad := range map[string]string{
		"empty":    " \n# only a comment\n",
		"garbage":  "hello world",
		"options":  `from="10.0.0.1" ` + ed,
		"rfc4716":  "---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n---- END SSH2 PUBLIC KEY ----",
		"too long": strings.Repeat("#", MaxGrantInput+1),
	} {
		if _, err := ParseGrantKeys(bad, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// StartGrant refuses keys with a problem.
	h := newRemoveHarness(t, "config:a")
	if _, err := h.engine().StartGrant(context.Background(), GrantRequest{
		Keys:    []GrantKeyInput{{PublicKey: strings.TrimSpace(string(rsa1024))}},
		HostIDs: []string{"config:a"},
	}); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("rsa 1024 granted: %v", err)
	}
	if _, err := h.engine().StartGrant(context.Background(), GrantRequest{
		Keys:    []GrantKeyInput{{PublicKey: ed, Comment: "two\nlines"}},
		HostIDs: []string{"config:a"},
	}); err == nil {
		t.Error("multi-line comment accepted")
	}
}

// If the user's own login fails after the write, the appended line is taken
// out again and the file is exactly as it was.
func TestGrantVerifyFailureRemovesTheLine(t *testing.T) {
	for name, orig := range map[string]string{
		"lf":    "",
		"noeol": "no final newline",
		"crlf":  "crlf",
	} {
		t.Run(name, func(t *testing.T) {
			h := newRemoveHarness(t, "config:a")
			switch orig {
			case "no final newline":
				h.setData("config:a", strings.TrimSuffix(h.defaultFile(), "\n"))
			case "crlf":
				h.setData("config:a", strings.ReplaceAll(h.defaultFile(), "\n", "\r\n"))
			}
			before := h.data("config:a")
			bob, _ := grantKey(t, "")
			var only onlyKeys
			h.net.onConnect = only.hook(failVerifyOn("config:a"))

			job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
			if err != nil {
				t.Fatal(err)
			}
			hj := hostJob(t, job, "config:a")
			if hj.State != HostFailed || !strings.Contains(hj.Error, "the added lines were removed again") {
				t.Fatalf("state %s error %q", hj.State, hj.Error)
			}
			if got := h.data("config:a"); got != before {
				t.Errorf("file =\n%q\nwant\n%q", got, before)
			}
			if n := len(h.server("config:a").writes); n != 2 {
				t.Errorf("%d writes, want 2 (append, undo)", n)
			}
			if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err == nil {
				t.Error("rollback of a failed host accepted")
			}
		})
	}
}

// A failed write that changed nothing leaves the host Failed with nothing
// to roll back.
func TestGrantFailedWriteChangesNothing(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	h.net.with(func() { h.net.servers["config:a"].FailWriteN = 1 })
	bob, _ := grantKey(t, "")
	orig := h.data("config:a")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	hj := hostJob(t, job, "config:a")
	if hj.State != HostFailed || !strings.Contains(hj.Error, "nothing was changed") {
		t.Fatalf("state %s error %q", hj.State, hj.Error)
	}
	if h.data("config:a") != orig {
		t.Error("file changed")
	}
	// A retry adds it.
	if err := h.engine().Retry(context.Background(), job.ID, []string{"config:a"}); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone {
		t.Fatalf("retry: %s %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); got != orig+pubOnly(bob)+" bob@laptop\n" {
		t.Errorf("file =\n%q", got)
	}
}

// A write that timed out is settled: if it landed, the host is verified
// and done; if its outcome stays unknown, the host stays Granting.
func TestGrantTimedOutWriteIsSettled(t *testing.T) {
	t.Run("landed", func(t *testing.T) {
		h := newRemoveHarness(t, "config:a")
		h.net.with(func() {
			s := h.net.servers["config:a"]
			s.LateWriteN, s.LateDelay = 1, 30*time.Millisecond
		})
		bob, _ := grantKey(t, "")
		orig := h.data("config:a")
		e := h.engine()
		e.HostTimeout = 50 * time.Millisecond
		job, err := e.StartGrant(context.Background(), h.grantRequest([]string{bob}))
		if err != nil {
			t.Fatal(err)
		}
		h.net.late.Wait()
		if hj := hostJob(t, job, "config:a"); hj.State != HostDone {
			t.Fatalf("state %s error %q", hj.State, hj.Error)
		}
		if got := h.data("config:a"); got != orig+pubOnly(bob)+" bob@laptop\n" {
			t.Errorf("file =\n%q", got)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		h := newRemoveHarness(t, "config:a")
		h.net.with(func() {
			s := h.net.servers["config:a"]
			s.LateWriteN, s.LateDelay, s.LateUnknown = 1, 30*time.Millisecond, true
		})
		bob, _ := grantKey(t, "")
		e := h.engine()
		e.HostTimeout = 50 * time.Millisecond
		job, err := e.StartGrant(context.Background(), h.grantRequest([]string{bob}))
		if err != nil {
			t.Fatal(err)
		}
		hj := hostJob(t, job, "config:a")
		if hj.State != HostGranting || !strings.Contains(hj.Error, "unknown") {
			t.Fatalf("state %s error %q", hj.State, hj.Error)
		}
		h.net.late.Wait()
		// Resume finds the line rossh appended and confirms it.
		if err := h.engine().Resume(context.Background(), job.ID); err != nil {
			t.Fatal(err)
		}
		if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error != "" {
			t.Fatalf("after resume: %s %q", hj.State, hj.Error)
		}
		if n := len(h.server("config:a").writes); n != 1 {
			t.Errorf("%d writes, want 1", n)
		}
	})
}

// A job interrupted after the write (state Granting, line in the file) is
// verified on Resume without a second line; one interrupted before the
// write appends it then.
func TestGrantResumeAfterInterruption(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	h.net.with(func() { h.net.servers["config:a"].DropAfterAdd = true })
	bob, _ := grantKey(t, "")
	orig := h.data("config:b")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostGranting || hj.Error == "" {
		t.Fatalf("a: state %s error %q", hj.State, hj.Error)
	}
	h.net.with(func() { h.net.servers["config:a"].offline = false })
	// b: pretend the run stopped before its write.
	j := h.loadJob(job.ID)
	bi := j.hostIndex("config:b")
	j.Hosts[bi].State = HostGranting
	if err := h.store.Save(j); err != nil {
		t.Fatal(err)
	}
	h.setData("config:b", orig)

	if err := h.engine().Resume(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j = h.loadJob(job.ID)
	for _, id := range []string{"config:a", "config:b"} {
		if hj := hostJob(t, j, id); hj.State != HostDone || hj.Error != "" {
			t.Errorf("%s: %s %q", id, hj.State, hj.Error)
		}
		if got := h.data(id); got != orig+pubOnly(bob)+" bob@laptop\n" {
			t.Errorf("%s: file =\n%q", id, got)
		}
	}
	if n := len(h.server("config:a").writes); n != 1 {
		t.Errorf("a: %d writes, want 1", n)
	}
}

func TestGrantRollbackRemovesOnlyTheAddedLine(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b", "config:c")
	bob, bobFP := grantKey(t, "")
	carol, carolFP := grantKey(t, "carol@desk")
	h.setData("config:b", strings.TrimSuffix(h.defaultFile(), "\n"))
	// c already has carol with the same (no) options, and lacks bob.
	h.setData("config:c", h.defaultFile()+carol+"\n")
	before := map[string]string{"config:a": h.data("config:a"), "config:b": h.data("config:b"), "config:c": h.data("config:c")}

	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob, carol}))
	if err != nil {
		t.Fatal(err)
	}
	c := hostJob(t, job, "config:c")
	if c.State != HostDone || len(c.GrantLines) != 1 || !reflect.DeepEqual(c.GrantPresent, []string{carolFP}) {
		t.Fatalf("c: %+v", c)
	}

	// a: someone appended another line after ours; the rollback still
	// removes exactly our lines.
	extra := otherKeyLine(t, "dave@laptop")
	h.setData("config:a", h.data("config:a")+extra+"\n")
	e := h.engine()
	if err := e.RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:a"); got != before["config:a"]+extra+"\n" {
		t.Errorf("a: file =\n%q", got)
	}
	// b: exact undo, including the missing final newline.
	if err := e.RollbackHost(context.Background(), job.ID, "config:b"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:b"); got != before["config:b"] {
		t.Errorf("b: file =\n%q\nwant\n%q", got, before["config:b"])
	}
	// c: carol was already there and stays.
	if err := e.RollbackHost(context.Background(), job.ID, "config:c"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:c"); got != before["config:c"] || countFP(got, carolFP) != 1 || countFP(got, bobFP) != 0 {
		t.Errorf("c: file =\n%q", got)
	}
	j := h.loadJob(job.ID)
	for _, id := range []string{"config:a", "config:b", "config:c"} {
		if hj := hostJob(t, j, id); hj.State != HostRolledBack || hj.Error != "" {
			t.Errorf("%s: %s %q", id, hj.State, hj.Error)
		}
	}
	if err := e.RollbackHost(context.Background(), job.ID, "config:a"); err == nil {
		t.Error("second rollback accepted")
	}
}

func TestGrantRollbackRefusesModifiedLine(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b")
	bob, bobFP := grantKey(t, "")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	line := job.Grant.Keys[0].Line

	// a: someone added options to the line rossh added.
	modified := strings.Replace(h.data("config:a"), line, "no-port-forwarding "+line, 1)
	h.setData("config:a", modified)
	err = h.engine().RollbackHost(context.Background(), job.ID, "config:a")
	if err == nil || !strings.Contains(err.Error(), "changed since rossh added it") {
		t.Fatalf("rollback of a modified line: %v", err)
	}
	if got := h.data("config:a"); got != modified {
		t.Errorf("file changed:\n%q", got)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error == "" {
		t.Errorf("a: %s %q", hj.State, hj.Error)
	}

	// b: only the comment changed; type, key and options still match.
	renamed := strings.Replace(h.data("config:b"), line, pubOnly(bob)+" bob (contractor)", 1)
	h.setData("config:b", renamed)
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:b"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:b"); countFP(got, bobFP) != 0 || got != h.defaultFile() {
		t.Errorf("b: file =\n%q", got)
	}

	// The whole job cannot be reverted while a refuses.
	if err := h.engine().RevertJob(context.Background(), job.ID); err == nil {
		t.Error("revert accepted")
	}
	if j := h.loadJob(job.ID); j.State != JobCompleted {
		t.Errorf("job %s", j.State)
	}
}

func TestGrantRevertNeverRemovesAlreadyPresentLines(t *testing.T) {
	h := newRemoveHarness(t, "config:a", "config:b", "config:c")
	bob, bobFP := grantKey(t, "bob@desk")
	h.setData("config:b", h.defaultFile()+bob+"\n")
	h.setData("config:c", h.defaultFile()+"no-pty "+bob+"\n")
	before := map[string]string{"config:a": h.data("config:a"), "config:b": h.data("config:b"), "config:c": h.data("config:c")}
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:b"); err == nil || !strings.Contains(err.Error(), "already on") {
		t.Errorf("rollback of an already present host: %v", err)
	}
	if err := h.engine().RevertJob(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := h.loadJob(job.ID)
	if j.State != JobReverted {
		t.Errorf("job %s", j.State)
	}
	for id, want := range before {
		if got := h.data(id); got != want {
			t.Errorf("%s: file =\n%q\nwant\n%q", id, got, want)
		}
	}
	if countFP(h.data("config:b"), bobFP) != 1 || countFP(h.data("config:c"), bobFP) != 1 {
		t.Error("a line that was there before was removed")
	}
	if hj := hostJob(t, j, "config:a"); hj.State != HostRolledBack {
		t.Errorf("a: %s", hj.State)
	}
	if hj := hostJob(t, j, "config:b"); hj.State != HostAlreadyPresent {
		t.Errorf("b: %s", hj.State)
	}
	if hj := hostJob(t, j, "config:c"); hj.State != HostPresentDifferent {
		t.Errorf("c: %s", hj.State)
	}
}

func TestGrantJobRoundTripsAndV1StillLoads(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	bob, _ := grantKey(t, "")
	req := h.grantRequest([]string{bob})
	req.Expires, req.From, req.Source, req.GitHubLogin = "2027-01-31", "10.0.0.0/8", GrantSourceGitHub, "bob-smith"
	job, err := h.engine().StartGrant(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(h.store.Dir, job.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"kind": "grant"`) || !strings.Contains(string(data), `"githubLogin": "bob-smith"`) {
		t.Errorf("job file:\n%s", data)
	}
	loaded := h.loadJob(job.ID)
	if !reflect.DeepEqual(loaded, job) {
		a, _ := json.Marshal(loaded)
		b, _ := json.Marshal(job)
		t.Errorf("round trip differs:\n%s\n%s", a, b)
	}
	if !loaded.IsGrant() || loaded.IsRotate() || loaded.IsRemove() {
		t.Errorf("kind helpers: %q", loaded.Kind)
	}
	c := loaded.Clone()
	c.Grant.Keys[0].Line = "changed"
	c.Hosts[0].GrantLines[0] = "changed"
	if loaded.Grant.Keys[0].Line == "changed" || loaded.Hosts[0].GrantLines[0] == "changed" {
		t.Error("Clone shares grant data")
	}

	// A job without a kind is a rotation.
	st := &Store{Dir: t.TempDir()}
	if err := os.WriteFile(filepath.Join(st.Dir, "20261208T060503Z-0a1b2c3d.json"), []byte(`{"id":"20261208T060503Z-0a1b2c3d","state":"finalized","hosts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	v1, err := st.Load("20261208T060503Z-0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	if !v1.IsRotate() || v1.IsGrant() || v1.Grant != nil {
		t.Errorf("v1 job: kind %q grant %+v", v1.Kind, v1.Grant)
	}
}

// Grant jobs refuse what only rotations do, and keep to the per-server
// lock with other jobs.
func TestGrantJobRefusesLocalOperations(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	bob, _ := grantKey(t, "")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	e := h.engine()
	if err := e.Finalize(context.Background(), job.ID, true); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("Finalize: %v", err)
	}
	if err := e.DeleteArchivedKey(job.ID); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("DeleteArchivedKey: %v", err)
	}
	if err := CheckGitSync(job); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("CheckGitSync: %v", err)
	}
	if err := CheckCloudSync(job); !errors.Is(err, ErrNotApplicable) {
		t.Errorf("CheckCloudSync: %v", err)
	}
	if err := e.CleanupBackups(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.BackupPath != "" || len(h.server("config:a").backups) != 0 {
		t.Errorf("backup left: %q", hj.BackupPath)
	}
}

func TestGrantSymlinkAndMissingFileAreUnsupported(t *testing.T) {
	h := newRemoveHarness(t, "config:link", "config:missing")
	h.net.with(func() {
		h.net.servers["config:link"].symlink = true
		s := h.net.servers["config:missing"]
		s.missing = true
		s.AlsoAccept = map[string]bool{h.oldFP(): true}
	})
	bob, _ := grantKey(t, "")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"config:link", "config:missing"} {
		if hj := hostJob(t, job, id); hj.State != HostUnsupported {
			t.Errorf("%s: %s %q", id, hj.State, hj.Error)
		}
		if h.server(id).writeCalls != 0 {
			t.Errorf("%s: written", id)
		}
	}
}

func TestPreviewGrant(t *testing.T) {
	h := newRemoveHarness(t, "config:new", "config:old", "config:same", "config:diff", "config:unprobed", "config:unsup")
	bob, bobFP := grantKey(t, "")
	req := h.grantRequest([]string{bob})
	req.Expires = "2027-01-31"
	opts := `expiry-time="20270131"`
	line := opts + " " + pubOnly(bob) + " bob@laptop"
	base := probe.KeyEntries([]byte(h.defaultFile()))
	withLine := func(l string) []probe.KeyEntry { return probe.KeyEntries([]byte(h.defaultFile() + l + "\n")) }
	m := probe.Matrix{Hosts: []probe.HostResult{
		{HostID: "config:new", Reachable: true, ServerVersion: "SSH-2.0-OpenSSH_9.6", Keys: base},
		{HostID: "config:old", Reachable: true, ServerVersion: "SSH-2.0-OpenSSH_7.4", Keys: base},
		{HostID: "config:same", Reachable: true, ServerVersion: "SSH-2.0-OpenSSH_7.4", Keys: withLine(line)},
		{HostID: "config:diff", Reachable: true, ServerVersion: "SSH-2.0-OpenSSH_9.6", Keys: withLine(bob)},
		{HostID: "config:unsup", Reachable: true, Unsupported: probe.ReasonSymlink},
	}}
	p, err := h.engine().PreviewGrant(req, m)
	if err != nil {
		t.Fatal(err)
	}
	if p.Options != opts || len(p.Keys) != 1 || p.Keys[0].Line != line || p.Keys[0].Fingerprint != bobFP {
		t.Fatalf("preview %+v", p)
	}
	want := map[string]PreviewOutcome{
		"config:new": PreviewChange, "config:old": PreviewSkip, "config:same": PreviewAlreadyPresent,
		"config:diff": PreviewPresentDifferent, "config:unprobed": PreviewUnknown, "config:unsup": PreviewUnsupported,
	}
	for _, ph := range p.Hosts {
		if ph.Outcome != want[ph.HostID] {
			t.Errorf("%s: outcome %s (%s), want %s", ph.HostID, ph.Outcome, ph.Reason, want[ph.HostID])
		}
		if ph.HostID == "config:new" {
			last := ph.Lines[len(ph.Lines)-1]
			if ph.Added != 1 || last.Kind != PreviewAdd || last.Text != line || len(ph.Lines) != len(base)+1 {
				t.Errorf("new: %+v", ph)
			}
		}
	}
	// Nothing was contacted or written.
	for id := range want {
		if s := h.server(id); s.writeCalls != 0 || s.defaultConnects != 0 {
			t.Errorf("%s contacted", id)
		}
	}
	if files := h.jobFiles(); len(files) != 0 {
		t.Errorf("jobs saved: %v", files)
	}
}

// heldGrantKey is a key the user holds (their new laptop key, say) that is
// granted like anyone else's.
func heldGrantKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	priv, line, _, err := keys.Generate(keys.KeyEd25519, 0, "me@new-laptop", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, strings.TrimSpace(string(line))
}

// holdFirst makes s the first key the user offers (so default-mode
// sessions log in with it when the host accepts it), before the old key.
func (h *harness) holdFirst(s ssh.Signer) {
	h.net.hold(s.PublicKey())
	h.net.with(func() {
		h.net.held = append([]ssh.PublicKey{s.PublicKey()}, h.net.held...)
		h.net.signers[ssh.FingerprintSHA256(s.PublicKey())] = s
	})
}

// A grant of a key the user holds, after the user's other key was removed
// from the host: rolling it back would lock the user out, so it is refused
// and nothing changes.
func TestGrantRollbackRefusesWhenOnlyTheGrantedKeyLogsIn(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	mine, line := heldGrantKey(t)
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{line}))
	if err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, job, "config:a"); hj.State != HostDone {
		t.Fatalf("grant: %s %q", hj.State, hj.Error)
	}
	h.holdFirst(mine)
	// The old key was removed from the host since (the Remove flow).
	h.setData("config:a", strings.Replace(h.data("config:a"), h.oldLine+"\n", "", 1))
	before := h.data("config:a")
	writes := h.server("config:a").writeCalls

	err = h.engine().RollbackHost(context.Background(), job.ID, "config:a")
	if err == nil || !strings.Contains(err.Error(), "lock you out") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("rollback: %v", err)
	}
	if got := h.data("config:a"); got != before {
		t.Errorf("file changed:\n%q", got)
	}
	if n := h.server("config:a").writeCalls; n != writes {
		t.Errorf("%d writes during the refused rollback", n-writes)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || hj.Error == "" {
		t.Errorf("host: %s %q", hj.State, hj.Error)
	}
	if err := h.engine().RevertJob(context.Background(), job.ID); err == nil {
		t.Error("revert accepted")
	}
	if got := h.data("config:a"); got != before {
		t.Errorf("file changed by revert:\n%q", got)
	}
}

// The editing session logged in with the granted key, but another key the
// user holds works: the rollback goes ahead, and the fresh login that
// proves access uses that other key.
func TestGrantRollbackProvesAnotherKeyWhenTheGrantedKeyLoggedIn(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	mine, line := heldGrantKey(t)
	orig := h.data("config:a")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{line}))
	if err != nil {
		t.Fatal(err)
	}
	h.holdFirst(mine)
	var only onlyKeys
	h.net.onConnect = only.hook(nil)
	firstDefault := len(h.server("config:a").defaultAuthed)

	if err := h.engine().RollbackHost(context.Background(), job.ID, "config:a"); err != nil {
		t.Fatal(err)
	}
	if got := h.data("config:a"); got != orig {
		t.Errorf("file =\n%q\nwant\n%q", got, orig)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostRolledBack {
		t.Errorf("host: %s %q", hj.State, hj.Error)
	}
	mineFP := ssh.FingerprintSHA256(mine.PublicKey())
	var authed []string
	h.net.with(func() { authed = append([]string(nil), h.net.servers["config:a"].defaultAuthed[firstDefault:]...) })
	if len(authed) == 0 || authed[0] != mineFP {
		t.Fatalf("the editing session logged in with %v, want the granted key first", authed)
	}
	for _, fp := range authed[1:] {
		if fp == mineFP {
			t.Errorf("a proof login used the removed key: %v", authed)
		}
	}
	if got := only.get(); len(got) != 1 || got[0] != h.oldFP() {
		t.Errorf("fresh verification logins %v, want one with the other key %s", got, h.oldFP())
	}
}

// If the fresh login fails after the lines were removed, they are put back
// and the host is not reported rolled back.
func TestGrantRollbackVerifyFailurePutsLinesBack(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	bob, bobFP := grantKey(t, "")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	before := h.data("config:a")
	h.net.onConnect = (&onlyKeys{}).hook(failVerifyOn("config:a"))
	writes := len(h.server("config:a").writes)

	err = h.engine().RollbackHost(context.Background(), job.ID, "config:a")
	if err == nil || !strings.Contains(err.Error(), "the lines were put back") {
		t.Fatalf("rollback: %v", err)
	}
	if got := h.data("config:a"); got != before || countFP(got, bobFP) != 1 {
		t.Errorf("file =\n%q\nwant\n%q", got, before)
	}
	if n := len(h.server("config:a").writes) - writes; n != 2 {
		t.Errorf("%d writes, want 2 (remove, put back)", n)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone || !strings.Contains(hj.Error, "put back") {
		t.Errorf("host: %s %q", hj.State, hj.Error)
	}
}

// If the lines cannot even be put back, the host is left Granting, never
// rolled back, and running the grant again adds them back.
func TestGrantRollbackUnconfirmedRestoreLeavesHostGranting(t *testing.T) {
	h := newRemoveHarness(t, "config:a")
	bob, bobFP := grantKey(t, "")
	job, err := h.engine().StartGrant(context.Background(), h.grantRequest([]string{bob}))
	if err != nil {
		t.Fatal(err)
	}
	// The server goes away right after the rollback's write (write 2).
	h.net.with(func() { h.net.servers["config:a"].DropAfterWriteN = 2 })
	e := h.engine()
	e.HostTimeout = 200 * time.Millisecond
	if err := e.RollbackHost(context.Background(), job.ID, "config:a"); err == nil || !strings.Contains(err.Error(), "could not be put back") {
		t.Fatalf("rollback: %v", err)
	}
	hj := hostJob(t, h.loadJob(job.ID), "config:a")
	if hj.State != HostGranting || !strings.Contains(hj.Error, "retry") {
		t.Fatalf("host: %s %q", hj.State, hj.Error)
	}
	h.net.with(func() {
		s := h.net.servers["config:a"]
		s.offline, s.DropAfterWriteN = false, 0
	})
	if err := h.engine().Retry(context.Background(), job.ID, []string{"config:a"}); err != nil {
		t.Fatal(err)
	}
	if hj := hostJob(t, h.loadJob(job.ID), "config:a"); hj.State != HostDone {
		t.Errorf("after retry: %s %q", hj.State, hj.Error)
	}
	if got := h.data("config:a"); countFP(got, bobFP) != 1 {
		t.Errorf("file after retry:\n%q", got)
	}
}
