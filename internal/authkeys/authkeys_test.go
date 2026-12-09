package authkeys

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testKey returns a deterministic Ed25519 public key derived from seed.
func testKey(t *testing.T, seed byte) ssh.PublicKey {
	t.Helper()
	s := bytes.Repeat([]byte{seed}, ed25519.SeedSize)
	pub, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(s).Public())
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// keyText returns "<type> <base64>" for the deterministic key derived from seed.
func keyText(t *testing.T, seed byte) string {
	t.Helper()
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(testKey(t, seed))))
}

func fp(t *testing.T, seed byte) string {
	t.Helper()
	return ssh.FingerprintSHA256(testKey(t, seed))
}

func TestRoundTripMessyFile(t *testing.T) {
	data, err := os.ReadFile("testdata/messy_authorized_keys")
	if err != nil {
		t.Fatal(err)
	}
	// Guard against a checkout that normalized the fixture's line endings.
	if !bytes.Contains(data, []byte("\r\n")) || bytes.HasSuffix(data, []byte("\n")) {
		t.Fatal("fixture must use CRLF and have no trailing EOL")
	}
	if !bytes.Equal(Parse(data).Bytes(), data) {
		t.Fatal("not byte-identical")
	}
}

func TestParseMessyFile(t *testing.T) {
	data, err := os.ReadFile("testdata/messy_authorized_keys")
	if err != nil {
		t.Fatal(err)
	}
	f := Parse(data)
	if f.EOL != "\r\n" {
		t.Fatalf("EOL = %q, want CRLF", f.EOL)
	}
	if f.TrailingEOL {
		t.Fatal("TrailingEOL = true, want false")
	}
	type want struct {
		isKey   bool
		options string
		comment string
		seed    byte
	}
	wants := []want{
		{isKey: false},                // # managed by hand
		{isKey: false},                // blank
		{true, "", "alice@laptop", 1}, // plain key
		{true, `from="10.0.0.1,10.0.0.2",no-pty,command="echo \"hi, there\""`, "bob@ci", 2},
		{isKey: false},         // whitespace only
		{isKey: false},         // not a key
		{true, "", "carol", 3}, // leading tab, padded comment
		{isKey: false},         // invalid key blob
		{isKey: false},         // blank
		{true, `no-port-forwarding,environment="A=b c"`, "", 4},
		{isKey: false},               // commented-out key
		{true, "", "last-no-eol", 5}, // last line, no EOL
	}
	if len(f.Lines) != len(wants) {
		t.Fatalf("got %d lines, want %d", len(f.Lines), len(wants))
	}
	for i, w := range wants {
		l := f.Lines[i]
		if strings.ContainsAny(l.Raw, "\r\n") {
			t.Errorf("line %d: Raw %q contains EOL bytes", i, l.Raw)
		}
		if l.IsKey != w.isKey {
			t.Errorf("line %d: IsKey = %v, want %v (raw %q)", i, l.IsKey, w.isKey, l.Raw)
			continue
		}
		if !w.isKey {
			if l.Key != nil || l.Fingerprint != "" || l.Options != "" || l.Comment != "" {
				t.Errorf("line %d: non-key line has key fields set: %+v", i, l)
			}
			continue
		}
		if l.Options != w.options {
			t.Errorf("line %d: Options = %q, want %q", i, l.Options, w.options)
		}
		if l.Comment != w.comment {
			t.Errorf("line %d: Comment = %q, want %q", i, l.Comment, w.comment)
		}
		if l.Fingerprint != fp(t, w.seed) {
			t.Errorf("line %d: Fingerprint = %q, want %q", i, l.Fingerprint, fp(t, w.seed))
		}
		if l.Key == nil || ssh.FingerprintSHA256(l.Key) != l.Fingerprint {
			t.Errorf("line %d: Key does not match Fingerprint", i)
		}
	}
}

func TestRoundTripEdgeCases(t *testing.T) {
	inputs := []string{
		"",
		"\n",
		"\r\n",
		"\n\n",
		"a",
		"a\n",
		"a\r\n",
		"a\r",
		"a\r\nb\nc",       // mixed endings
		"a\nb\r\nc\r\n",   // mixed endings, LF detected first
		" \t# x \r\n\r\n", // whitespace and comment
		"\x00\xff garbage\n",
	}
	for _, in := range inputs {
		if got := string(Parse([]byte(in)).Bytes()); got != in {
			t.Errorf("round trip of %q gave %q", in, got)
		}
	}
}

func TestParseEOLDetection(t *testing.T) {
	cases := []struct {
		in       string
		eol      string
		trailing bool
	}{
		{"", "\n", false},
		{"a", "\n", false},
		{"a\n", "\n", true},
		{"a\r\nb", "\r\n", false},
		{"a\r\nb\r\n", "\r\n", true},
		{"a\nb\r\n", "\n", true},
	}
	for _, c := range cases {
		f := Parse([]byte(c.in))
		if f.EOL != c.eol || f.TrailingEOL != c.trailing {
			t.Errorf("Parse(%q): EOL=%q TrailingEOL=%v, want %q %v", c.in, f.EOL, f.TrailingEOL, c.eol, c.trailing)
		}
	}
}

func TestParseOptionsWithQuotedSpaces(t *testing.T) {
	f := Parse([]byte(`command="echo hi there",no-pty ` + keyText(t, 1) + " c1" + "\n"))
	if len(f.Lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(f.Lines))
	}
	l := f.Lines[0]
	if !l.IsKey {
		t.Fatal("IsKey = false")
	}
	if l.Options != `command="echo hi there",no-pty` {
		t.Fatalf("Options = %q", l.Options)
	}
	if l.Comment != "c1" {
		t.Fatalf("Comment = %q", l.Comment)
	}
	if l.Fingerprint != fp(t, 1) {
		t.Fatalf("Fingerprint = %q, want %q", l.Fingerprint, fp(t, 1))
	}
}

func TestParseOptionsWithEscapedQuotes(t *testing.T) {
	opts := `command="printf \"a b, c\"",from="1.2.3.4"`
	f := Parse([]byte(opts + "\t" + keyText(t, 2) + " me@host"))
	l := f.Lines[0]
	if !l.IsKey || l.Options != opts || l.Comment != "me@host" || l.Fingerprint != fp(t, 2) {
		t.Fatalf("got %+v", l)
	}
}

func TestParseRejectsInvalidLines(t *testing.T) {
	lines := []string{
		"# " + keyText(t, 1),                          // comment
		"opt1 opt2 " + keyText(t, 1),                  // two option fields
		`command="unterminated ` + keyText(t, 1),      // unmatched quote
		"ssh-rsa " + strings.Fields(keyText(t, 1))[1], // declared type mismatches blob
		"ssh-ed25519",                                 // type only
		"ssh-ed25519 !!!notbase64!!!",                 // bad base64
	}
	for _, raw := range lines {
		l := Parse([]byte(raw)).Lines[0]
		if l.IsKey || l.Key != nil || l.Fingerprint != "" {
			t.Errorf("%q parsed as a key", raw)
		}
		if l.Raw != raw {
			t.Errorf("Raw = %q, want %q", l.Raw, raw)
		}
	}
}

func TestIndexOf(t *testing.T) {
	data := keyText(t, 1) + "\n# c\nno-pty " + keyText(t, 2) + "\n" + keyText(t, 1) + " dup\n"
	f := Parse([]byte(data))
	if got := f.IndexOf(fp(t, 1)); len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Fatalf("IndexOf(key1) = %v, want [0 3]", got)
	}
	if got := f.IndexOf(fp(t, 2)); len(got) != 1 || got[0] != 2 {
		t.Fatalf("IndexOf(key2) = %v, want [2]", got)
	}
	if got := f.IndexOf(fp(t, 9)); len(got) != 0 {
		t.Fatalf("IndexOf(absent) = %v, want none", got)
	}
	if got := f.IndexOf(""); len(got) != 0 {
		t.Fatalf(`IndexOf("") = %v, want none`, got)
	}
}

func TestRemoveFingerprintRemovesAllCopies(t *testing.T) {
	for _, eol := range []string{"\n", "\r\n"} {
		keyA, keyB, keyOld := keyText(t, 1), keyText(t, 2), keyText(t, 3)
		data := keyA + eol + "no-pty " + keyOld + eol + keyB + eol + keyOld + eol
		f := Parse([]byte(data))
		removed := f.RemoveFingerprint(fp(t, 3))
		if len(removed) != 2 {
			t.Fatalf("removed %d lines, want 2", len(removed))
		}
		if removed[0].Raw != "no-pty "+keyOld || removed[1].Raw != keyOld {
			t.Fatalf("removed wrong lines: %q, %q", removed[0].Raw, removed[1].Raw)
		}
		if got, want := string(f.Bytes()), keyA+eol+keyB+eol; got != want {
			t.Fatalf("remaining = %q, want %q", got, want)
		}
	}
}

func TestRemoveFingerprintEmptyOrAbsentIsNoop(t *testing.T) {
	data := "# comment\n\ngarbage\n" + keyText(t, 1) + "\n"
	f := Parse([]byte(data))
	if removed := f.RemoveFingerprint(""); len(removed) != 0 {
		t.Fatalf(`RemoveFingerprint("") removed %d lines`, len(removed))
	}
	if removed := f.RemoveFingerprint(fp(t, 9)); len(removed) != 0 {
		t.Fatalf("RemoveFingerprint(absent) removed %d lines", len(removed))
	}
	if got := string(f.Bytes()); got != data {
		t.Fatalf("file changed: %q", got)
	}
}

func TestRemoveLastLineKeepsPreviousLineTerminator(t *testing.T) {
	// The removed key is the last line and the file has no trailing EOL; the
	// line before it must keep its own CRLF terminator.
	data := "# keep\r\n" + keyText(t, 1) + "\r\n" + keyText(t, 3)
	f := Parse([]byte(data))
	f.RemoveFingerprint(fp(t, 3))
	if got, want := string(f.Bytes()), "# keep\r\n"+keyText(t, 1)+"\r\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRemoveEveryLine(t *testing.T) {
	f := Parse([]byte(keyText(t, 3) + "\n"))
	f.RemoveFingerprint(fp(t, 3))
	if got := f.Bytes(); len(got) != 0 {
		t.Fatalf("got %q, want empty", got)
	}
}

func TestInsertAfterKeepsEOLStyle(t *testing.T) {
	f := Parse([]byte("a\r\nb\r\n"))
	f.InsertAfter(0, "new")
	if got, want := string(f.Bytes()), "a\r\nnew\r\nb\r\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	f.InsertAfter(-1, "end")
	if got, want := string(f.Bytes()), "a\r\nnew\r\nb\r\nend\r\n"; got != want {
		t.Fatalf("append: got %q, want %q", got, want)
	}
}

func TestInsertAfterIntoFileWithoutTrailingEOL(t *testing.T) {
	f := Parse([]byte("a"))
	f.InsertAfter(0, "b")
	if got := string(f.Bytes()); got != "a\nb" {
		t.Fatalf("got %q, want %q", got, "a\nb")
	}
	if f.TrailingEOL {
		t.Fatal("TrailingEOL changed")
	}

	f = Parse([]byte("x\r\na"))
	f.InsertAfter(-1, "b")
	if got := string(f.Bytes()); got != "x\r\na\r\nb" {
		t.Fatalf("CRLF: got %q", got)
	}
}

func TestInsertAfterPreservesMixedEndings(t *testing.T) {
	// LF detected first; the CRLF line keeps its CRLF, new lines use LF.
	f := Parse([]byte("a\nb\r\nc\n"))
	f.InsertAfter(1, "new")
	if got, want := string(f.Bytes()), "a\nb\r\nnew\nc\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestInsertIntoEmptyFile(t *testing.T) {
	f := Parse(nil)
	line := FormatLine("", testKey(t, 1), "rossh 2026-12-08")
	f.InsertAfter(-1, line)
	if got, want := string(f.Bytes()), line+"\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestInsertedLineIsParsed(t *testing.T) {
	f := Parse([]byte(keyText(t, 1) + " old\n"))
	f.InsertAfter(0, FormatLine(`from="10.0.0.0/8"`, testKey(t, 2), "new"))
	if got := f.IndexOf(fp(t, 2)); len(got) != 1 || got[0] != 1 {
		t.Fatalf("IndexOf(new) = %v, want [1]", got)
	}
	l := f.Lines[1]
	if !l.IsKey || l.Options != `from="10.0.0.0/8"` || l.Comment != "new" {
		t.Fatalf("inserted line parsed as %+v", l)
	}
}

func TestInsertRejectsMultilineRaw(t *testing.T) {
	for _, raw := range []string{"a\nb", "a\n", "\n"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("InsertAfter(%q) did not panic", raw)
				}
			}()
			Parse([]byte("x\n")).InsertAfter(0, raw)
		}()
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Reinsert(%q) did not panic", raw)
				}
			}()
			Parse([]byte("x\n")).Reinsert([]string{raw}, 0)
		}()
	}
}

// Lines are split only on '\n' (as sshd does), so a stray '\r' is part of a
// line. Lines the parser accepts must survive a remove/reinsert round trip.
func TestRemoveThenReinsertLineEndingInCR(t *testing.T) {
	// CRLF file whose key line ends in "\r\r\n": Raw keeps one '\r'.
	data := "a\r\n" + keyText(t, 3) + " old\r\r\nb\r\n"
	f := Parse([]byte(data))
	if l := f.Lines[1]; !l.IsKey || !strings.HasSuffix(l.Raw, "\r") {
		t.Fatalf("line 1 = %+v, want a key whose Raw ends in CR", l)
	}
	removed := f.RemoveFingerprint(fp(t, 3))
	if len(removed) != 1 {
		t.Fatalf("removed %d lines, want 1", len(removed))
	}
	f.Reinsert([]string{removed[0].Raw}, 1)
	if got := string(f.Bytes()); got != data {
		t.Fatalf("got %q, want %q", got, data)
	}

	// Final line ending in a bare '\r' and no '\n'.
	g := Parse([]byte("a\n" + keyText(t, 3) + "\r"))
	if l := g.Lines[1]; !l.IsKey || !strings.HasSuffix(l.Raw, "\r") {
		t.Fatalf("last line = %+v, want a key whose Raw ends in CR", l)
	}
	removed = g.RemoveFingerprint(fp(t, 3))
	g.Reinsert([]string{removed[0].Raw}, 1)
	if got := g.IndexOf(fp(t, 3)); len(got) != 1 || got[0] != 1 {
		t.Fatalf("IndexOf(old) after reinsert = %v, want [1]", got)
	}
	if got, want := string(g.Bytes()), "a\n"+keyText(t, 3)+"\r\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestInsertAfterCommentWithEmbeddedCR(t *testing.T) {
	data := keyText(t, 1) + " c\rjunk\n"
	f := Parse([]byte(data))
	old := f.Lines[0]
	if !old.IsKey || old.Comment != "c\rjunk" {
		t.Fatalf("parsed %+v, want key with comment %q", old, "c\rjunk")
	}
	newLine := FormatLine(old.Options, testKey(t, 2), NextComment(old.Comment, time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)))
	f.InsertAfter(0, newLine)
	if got := f.IndexOf(fp(t, 2)); len(got) != 1 || got[0] != 1 {
		t.Fatalf("IndexOf(new) = %v, want [1]", got)
	}
	if got, want := string(f.Bytes()), data+newLine+"\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReinsertIsIdempotent(t *testing.T) {
	old := keyText(t, 3) + " old"
	raws := []string{old, "no-pty " + old}
	data := keyText(t, 1) + "\n" + keyText(t, 2) + "\n"
	f := Parse([]byte(data))
	f.Reinsert(raws, 1)
	f.Reinsert(raws, 1)
	want := keyText(t, 1) + "\n" + old + "\nno-pty " + old + "\n" + keyText(t, 2) + "\n"
	if got := string(f.Bytes()); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := f.IndexOf(fp(t, 3)); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("IndexOf(old) = %v, want [1 2]", got)
	}
}

func TestReinsertNoopWhenKeyPresentElsewhere(t *testing.T) {
	// The old key already exists (e.g. re-added by hand with other options):
	// nothing is inserted.
	data := "# c\n" + `from="1.2.3.4" ` + keyText(t, 3) + " other\n"
	f := Parse([]byte(data))
	f.Reinsert([]string{keyText(t, 3) + " old"}, 0)
	if got := string(f.Bytes()); got != data {
		t.Fatalf("file changed: %q", got)
	}
}

func TestReinsertClampsIndex(t *testing.T) {
	old := keyText(t, 3) + " old"

	f := Parse([]byte("a\r\nb"))
	f.Reinsert([]string{old}, 99)
	if got, want := string(f.Bytes()), "a\r\nb\r\n"+old; got != want {
		t.Fatalf("high index: got %q, want %q", got, want)
	}

	f = Parse([]byte("a\n"))
	f.Reinsert([]string{old}, -5)
	if got, want := string(f.Bytes()), old+"\na\n"; got != want {
		t.Fatalf("negative index: got %q, want %q", got, want)
	}

	f = Parse(nil)
	f.Reinsert([]string{old}, 3)
	if got, want := string(f.Bytes()), old+"\n"; got != want {
		t.Fatalf("empty file: got %q, want %q", got, want)
	}
}

func TestRotationLeavesOtherLinesUntouched(t *testing.T) {
	data, err := os.ReadFile("testdata/messy_authorized_keys")
	if err != nil {
		t.Fatal(err)
	}
	f := Parse(data)
	oldIdx := f.IndexOf(fp(t, 2))
	if len(oldIdx) != 1 {
		t.Fatalf("IndexOf(old) = %v", oldIdx)
	}
	old := f.Lines[oldIdx[0]]
	newLine := FormatLine(old.Options, testKey(t, 7), NextComment(old.Comment, time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)))
	f.InsertAfter(oldIdx[0], newLine)
	removed := f.RemoveFingerprint(old.Fingerprint)

	want := bytes.Replace(data, []byte(old.Raw), []byte(newLine), 1)
	if got := f.Bytes(); !bytes.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}

	// Rollback: restore the old line at its position, drop the new one.
	g := Parse(f.Bytes())
	g.Reinsert([]string{removed[0].Raw}, oldIdx[0])
	g.RemoveFingerprint(fp(t, 7))
	if !bytes.Equal(g.Bytes(), data) {
		t.Fatalf("rollback not byte-identical:\n%q", g.Bytes())
	}
}

func TestFormatLine(t *testing.T) {
	k := keyText(t, 1)
	cases := []struct {
		options, comment, want string
	}{
		{"", "", k},
		{"", "me rossh 2026-12-08", k + " me rossh 2026-12-08"},
		{`from="a,b",no-pty`, "", `from="a,b",no-pty ` + k},
		{`command="x y"`, "c", `command="x y" ` + k + " c"},
	}
	for _, c := range cases {
		if got := FormatLine(c.options, testKey(t, 1), c.comment); got != c.want {
			t.Errorf("FormatLine(%q, k, %q) = %q, want %q", c.options, c.comment, got, c.want)
		}
	}
}

func TestNextComment(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	cases := map[string]string{
		"":                         "rossh 2026-12-08",
		"me@mac":                   "me@mac rossh 2026-12-08",
		"me@mac rossh 2025-01-02":  "me@mac rossh 2026-12-08",
		"rossh 2025-01-02":         "rossh 2026-12-08",
		"me@mac  rossh 2025-01-02": "me@mac rossh 2026-12-08",
		"rossh-laptop":             "rossh-laptop rossh 2026-12-08",
		"me rossh 2025-01-02 x":    "me rossh 2025-01-02 x rossh 2026-12-08",
		"notrossh 2025-01-02":      "notrossh 2025-01-02 rossh 2026-12-08",
	}
	for in, want := range cases {
		if got := NextComment(in, now); got != want {
			t.Errorf("NextComment(%q) = %q, want %q", in, got, want)
		}
	}
	// The date is taken in UTC, like every other rossh timestamp.
	late := time.Date(2026, 12, 8, 23, 30, 0, 0, time.FixedZone("UTC-5", -5*3600))
	if got := NextComment("", late); got != "rossh 2026-12-09" {
		t.Errorf("NextComment with non-UTC time = %q, want rossh 2026-12-09", got)
	}
}

func TestReinsertAtRestoresScatteredLinesExactly(t *testing.T) {
	orig := "# keys\n" + keyText(t, 1) + " a\n" + `no-pty ` + keyText(t, 2) + " dup1\n" +
		keyText(t, 3) + " c\n\n" + keyText(t, 2) + " dup2\n" + keyText(t, 4) + "\n"
	f := Parse([]byte(orig))
	idx := f.IndexOf(fp(t, 2))
	removed := f.RemoveFingerprint(fp(t, 2))
	raws := []string{removed[0].Raw, removed[1].Raw}

	f.ReinsertAt(raws, idx)
	if got := string(f.Bytes()); got != orig {
		t.Fatalf("got\n%q\nwant\n%q", got, orig)
	}
	// Restoring again changes nothing.
	f.ReinsertAt(raws, idx)
	if got := string(f.Bytes()); got != orig {
		t.Fatalf("second ReinsertAt changed the file:\n%q", got)
	}
}

func TestReinsertAtFirstLineAndCRLF(t *testing.T) {
	orig := keyText(t, 2) + " first\r\n" + keyText(t, 1) + "\r\n" + keyText(t, 2) + " last\r\n"
	f := Parse([]byte(orig))
	idx := f.IndexOf(fp(t, 2))
	removed := f.RemoveFingerprint(fp(t, 2))
	f.ReinsertAt([]string{removed[0].Raw, removed[1].Raw}, idx)
	if got := string(f.Bytes()); got != orig {
		t.Fatalf("got %q, want %q", got, orig)
	}
}

func TestReinsertAtClampsAndSorts(t *testing.T) {
	f := Parse([]byte(keyText(t, 1) + "\n"))
	f.ReinsertAt([]string{keyText(t, 3) + " late", keyText(t, 2) + " early"}, []int{99, -4})
	want := keyText(t, 2) + " early\n" + keyText(t, 1) + "\n" + keyText(t, 3) + " late\n"
	if got := string(f.Bytes()); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestReinsertAtNoopWhenKeyPresent(t *testing.T) {
	data := keyText(t, 1) + "\n" + keyText(t, 2) + " still here\n"
	f := Parse([]byte(data))
	f.ReinsertAt([]string{keyText(t, 2) + " old"}, []int{0})
	if got := string(f.Bytes()); got != data {
		t.Fatalf("got %q", got)
	}
}

func TestReinsertAtRejectsMismatchedIndexes(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("ReinsertAt with mismatched lengths did not panic")
		}
	}()
	Parse([]byte("x\n")).ReinsertAt([]string{keyText(t, 1)}, nil)
}
