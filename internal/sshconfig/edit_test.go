package sshconfig

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const (
	testTS      = "20261208T060503Z"
	newKeyTilde = "~/.ssh/id_ed25519_rossh_20261208"
)

// editEnv is a fake home directory with an ~/.ssh/config tree.
type editEnv struct {
	home   string
	sshDir string
	root   string
}

// newEditEnv points the package home at a temporary directory and writes the
// given files, relative to ~/.ssh, into it.
func newEditEnv(t *testing.T, files map[string]string) *editEnv {
	t.Helper()
	h := t.TempDir()
	oldHome, oldUser := home, currentUser
	home, currentUser = h, "tester"
	t.Cleanup(func() { home, currentUser = oldHome, oldUser })

	e := &editEnv{home: h, sshDir: filepath.Join(h, ".ssh")}
	e.root = filepath.Join(e.sshDir, "config")
	if err := os.MkdirAll(e.sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		e.write(t, name, content)
	}
	return e
}

func (e *editEnv) path(name string) string { return filepath.Join(e.sshDir, filepath.FromSlash(name)) }

func (e *editEnv) write(t *testing.T, name, content string) {
	t.Helper()
	p := e.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *editEnv) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(e.path(name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (e *editEnv) load(t *testing.T) *Config {
	t.Helper()
	c, err := Load(e.root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func (e *editEnv) oldKey() string { return filepath.Join(e.sshDir, "id_rsa") }
func (e *editEnv) newKey() string { return filepath.Join(e.sshDir, "id_ed25519_rossh_20261208") }

func (e *editEnv) plan(t *testing.T, rotated ...string) []Edit {
	t.Helper()
	edits, err := e.load(t).PlanIdentityEdits(e.oldKey(), e.newKey(), rotated)
	if err != nil {
		t.Fatalf("PlanIdentityEdits: %v", err)
	}
	return edits
}

func assertEdits(t *testing.T, got, want []Edit) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("edits mismatch\n got: %#v\nwant: %#v", got, want)
	}
}

// identityFilesAfter reloads the config and resolves alias.
func (e *editEnv) identityFilesAfter(t *testing.T, alias string) []string {
	t.Helper()
	return e.load(t).Resolve(alias).IdentityFiles
}

func TestPlanAddsAfterExplicitIdentity(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host a\n  IdentityFile ~/.ssh/id_rsa\n"})
	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "  IdentityFile " + newKeyTilde},
		{File: e.root, Line: 2, Kind: EditDelete, Text: "  IdentityFile ~/.ssh/id_rsa"},
	})

	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	if got, want := e.read(t, "config"), "Host a\n  IdentityFile "+newKeyTilde+"\n"; got != want {
		t.Fatalf("config after apply = %q, want %q", got, want)
	}
}

func TestPlanKeepsOldLineWhenBlockServesUnrotatedHost(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host a b\n IdentityFile ~/.ssh/id_rsa\n"})
	assertEdits(t, e.plan(t, "a"), []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: " IdentityFile " + newKeyTilde},
	})
}

// The old line is never deleted from a top-level block or from a block whose
// patterns use wildcards or negation, even when every host in the config was
// rotated: hosts known only to rossh or typed ad hoc may still rely on it.
func TestPlanPatternOrTopLevelBlockNeverDeletesOldLine(t *testing.T) {
	cases := map[string]struct {
		cfg     string
		line    int
		indent  string
		rotated []string
	}{
		"wildcard": {
			cfg:  "Host *\n    IdentityFile ~/.ssh/id_rsa\n\nHost a\n    HostName a.example.com\n\nHost b\n    HostName b.example.com\n",
			line: 2, indent: "    ", rotated: []string{"a", "b"},
		},
		"question mark": {
			cfg:  "Host web?\n    IdentityFile ~/.ssh/id_rsa\nHost web1\n    User u\n",
			line: 2, indent: "    ", rotated: []string{"web1"},
		},
		"negation": {
			cfg:  "Host a !b\n    IdentityFile ~/.ssh/id_rsa\n",
			line: 2, indent: "    ", rotated: []string{"a"},
		},
		"top level": {
			cfg:  "IdentityFile ~/.ssh/id_rsa\n\nHost a\n    HostName x\n",
			line: 1, indent: "", rotated: []string{"a"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEditEnv(t, map[string]string{"config": tc.cfg})
			assertEdits(t, e.plan(t, tc.rotated...), []Edit{
				{File: e.root, Line: tc.line, Kind: EditInsertAfter, Text: tc.indent + "IdentityFile " + newKeyTilde},
			})
		})
	}
}

// One fragment Included from two Host sections is one physical line: it is
// inserted after once and deleted only when both hosts were rotated.
func TestPlanSharedIncludedLine(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config":      "Host a\n    Include common.conf\n\nHost b\n    Include common.conf\n",
		"common.conf": "IdentityFile ~/.ssh/id_rsa\n",
	})
	common := e.path("common.conf")
	insert := Edit{File: common, Line: 1, Kind: EditInsertAfter, Text: "IdentityFile " + newKeyTilde}

	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{insert})
	assertEdits(t, e.plan(t, "a", "b"), []Edit{
		insert,
		{File: common, Line: 1, Kind: EditDelete, Text: "IdentityFile ~/.ssh/id_rsa"},
	})

	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatal(err)
	}
	if got, want := e.identityFilesAfter(t, "b"), []string{e.oldKey(), e.newKey()}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unrotated b IdentityFiles = %v, want %v", got, want)
	}
}

func TestPlanWildcardBlockWithoutConcreteHostsIsNotDeleted(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host *.example.com\n    IdentityFile ~/.ssh/id_rsa\n"})
	assertEdits(t, e.plan(t), []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
	})
}

func TestPlanDefaultIdentityHostGetsOwnLine(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host a\n HostName x\n\nHost b\n HostName y\n"})
	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: " IdentityFile " + newKeyTilde},
	})
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	if got, want := e.identityFilesAfter(t, "a"), []string{e.newKey()}; !reflect.DeepEqual(got, want) {
		t.Fatalf("a IdentityFiles = %v, want %v", got, want)
	}
	// b relied on the default identities and must still do so.
	if got := e.identityFilesAfter(t, "b"); !reflect.DeepEqual(got, e.defaultIdentities()) {
		t.Fatalf("b IdentityFiles = %v, want defaults", got)
	}
}

func (e *editEnv) defaultIdentities() []string {
	var out []string
	for _, n := range defaultIdentityNames {
		out = append(out, filepath.Join(e.sshDir, n))
	}
	return out
}

func TestPlanDefaultIdentityEmptyHostBlock(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host a\n\nHost b\n\tHostName y\n"})
	assertEdits(t, e.plan(t, "a"), []Edit{
		{File: e.root, Line: 1, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
	})
}

// A Host line that also names an unrotated host must not get the new line:
// that host relies on the default identities, and any IdentityFile would make
// OpenSSH stop trying them.
func TestPlanDefaultIdentitySharedBlockGetsAppendedBlock(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host a b\n    HostName x\n"})
	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditAppendBlock, Text: "Host a\n    IdentityFile " + newKeyTilde},
	})
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	if got := e.identityFilesAfter(t, "b"); !reflect.DeepEqual(got, e.defaultIdentities()) {
		t.Fatalf("b IdentityFiles = %v, want defaults", got)
	}
}

func TestPlanHostOnlyInPatternGetsAppendedBlock(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host *.example.com\n    User deploy\n"})
	edits := e.plan(t, "web.example.com")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditAppendBlock, Text: "Host web.example.com\n    IdentityFile " + newKeyTilde},
	})
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	want := "Host *.example.com\n    User deploy\nHost web.example.com\n    IdentityFile " + newKeyTilde + "\n"
	if got := e.read(t, "config"); got != want {
		t.Fatalf("config = %q, want %q", got, want)
	}
	if got := e.identityFilesAfter(t, "web.example.com"); !reflect.DeepEqual(got, []string{e.newKey()}) {
		t.Fatalf("IdentityFiles = %v", got)
	}
	if got := e.identityFilesAfter(t, "api.example.com"); !reflect.DeepEqual(got, e.defaultIdentities()) {
		t.Fatalf("api.example.com IdentityFiles = %v, want defaults", got)
	}
}

func TestPlanEditsIncludedFile(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config":        "Include conf.d/*.conf\n\nHost other\n    HostName o\n",
		"conf.d/1.conf": "Host a\n    HostName a.example.com\n    IdentityFile ~/.ssh/id_rsa\n",
	})
	inc := e.path("conf.d/1.conf")
	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{
		{File: inc, Line: 3, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
		{File: inc, Line: 3, Kind: EditDelete, Text: "    IdentityFile ~/.ssh/id_rsa"},
	})
	backups, err := ApplyEdits(edits, testTS)
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	if want := map[string]string{inc: inc + ".rossh-" + testTS}; !reflect.DeepEqual(backups, want) {
		t.Fatalf("backups = %v, want %v", backups, want)
	}
	if got := e.read(t, "config"); got != "Include conf.d/*.conf\n\nHost other\n    HostName o\n" {
		t.Fatalf("root config changed: %q", got)
	}
}

func TestPlanResolvesTokensToOldPath(t *testing.T) {
	for _, line := range []string{
		"IdentityFile %d/.ssh/id_rsa",
		"IdentityFile ~/.ssh/%r_key",
		"IdentityFile \"~/.ssh/id_rsa\"",
		"IdentityFile=~/.ssh/id_rsa",
	} {
		t.Run(line, func(t *testing.T) {
			e := newEditEnv(t, map[string]string{"config": "Host a\n    User id\n    " + strings.Replace(line, "%r_key", "%r_rsa", 1) + "\n"})
			edits := e.plan(t, "a")
			assertEdits(t, edits, []Edit{
				{File: e.root, Line: 3, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
				{File: e.root, Line: 3, Kind: EditDelete, Text: "    " + strings.Replace(line, "%r_key", "%r_rsa", 1)},
			})
		})
	}
	t.Run("absolute", func(t *testing.T) {
		e := newEditEnv(t, nil)
		e.write(t, "config", "Host a\n    IdentityFile "+e.oldKey()+"\n")
		assertEdits(t, e.plan(t, "a"), []Edit{
			{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
			{File: e.root, Line: 2, Kind: EditDelete, Text: "    IdentityFile " + e.oldKey()},
		})
	})
}

// A per-host token that names the old key for one host only must not be
// deleted: for the other host it names a different key.
func TestPlanHostDependentTokenNotDeleted(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host id other\n    IdentityFile ~/.ssh/%n_rsa\n"})
	assertEdits(t, e.plan(t, "id", "other"), []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
	})
}

func TestPlanSeveralBlocksPerHeader(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config":     "Host a\n    HostName x\n    Include extra.conf\n    User u\n\nHost b\n    HostName y\n",
		"extra.conf": "Port 2222\n",
	})
	assertEdits(t, e.plan(t, "a"), []Edit{
		{File: e.root, Line: 4, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
	})
}

func TestPlanNoEditsWhenPathsEqualOrNothingToDo(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "Host a\n    IdentityFile ~/.ssh/id_rsa\n"})
	edits, err := e.load(t).PlanIdentityEdits(e.oldKey(), e.oldKey(), []string{"a"})
	if err != nil || len(edits) != 0 {
		t.Fatalf("same paths: edits=%v err=%v", edits, err)
	}
	// A host that already resolves to the new key needs nothing.
	e.write(t, "config", "Host a\n    IdentityFile ~/.ssh/other\n    IdentityFile "+newKeyTilde+"\n")
	if edits := e.plan(t, "a"); len(edits) != 0 {
		t.Fatalf("already present: edits=%v", edits)
	}
}

func TestPlanNewPathRoundTrips(t *testing.T) {
	for name, rel := range map[string]string{
		"spaces":  "my keys/id_ed25519",
		"percent": "id_ed25519_100%",
		"quote":   `we"ird`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEditEnv(t, map[string]string{"config": "Host a\n    IdentityFile ~/.ssh/id_rsa\n"})
			newPath := filepath.Join(e.sshDir, filepath.FromSlash(rel))
			edits, err := e.load(t).PlanIdentityEdits(e.oldKey(), newPath, []string{"a"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ApplyEdits(edits, testTS); err != nil {
				t.Fatal(err)
			}
			if got := e.identityFilesAfter(t, "a"); !reflect.DeepEqual(got, []string{newPath}) {
				t.Fatalf("IdentityFiles = %q, want %q (config %q)", got, newPath, e.read(t, "config"))
			}
		})
	}
	t.Run("outside home", func(t *testing.T) {
		e := newEditEnv(t, map[string]string{"config": "Host a\n    IdentityFile ~/.ssh/id_rsa\n"})
		newPath := filepath.Join(t.TempDir(), "keys", "id_ed25519")
		edits, err := e.load(t).PlanIdentityEdits(e.oldKey(), newPath, []string{"a"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyEdits(edits, testTS); err != nil {
			t.Fatal(err)
		}
		if got := e.identityFilesAfter(t, "a"); !reflect.DeepEqual(got, []string{newPath}) {
			t.Fatalf("IdentityFiles = %q, want %q", got, newPath)
		}
	})
}

func TestPlanMatchReturnsErrHasMatch(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config": "Host a\n    IdentityFile ~/.ssh/id_rsa\n\nMatch exec \"true\"\n    User x\n",
	})
	edits, err := e.load(t).PlanIdentityEdits(e.oldKey(), e.newKey(), []string{"a"})
	if !errors.Is(err, ErrHasMatch) {
		t.Fatalf("err = %v, want ErrHasMatch", err)
	}
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
		{File: e.root, Line: 2, Kind: EditDelete, Text: "    IdentityFile ~/.ssh/id_rsa"},
	})
	msg := ManualInstructions(edits)
	for _, want := range []string{e.root, "line 2", "IdentityFile " + newKeyTilde, "IdentityFile ~/.ssh/id_rsa"} {
		if !strings.Contains(msg, want) {
			t.Errorf("ManualInstructions missing %q:\n%s", want, msg)
		}
	}
}

func TestPlanMatchInIncludingFileReturnsErrHasMatch(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config":        "Include conf.d/*\nMatch host a\n    User x\n",
		"conf.d/a.conf": "Host a\n    IdentityFile ~/.ssh/id_rsa\n",
	})
	_, err := e.load(t).PlanIdentityEdits(e.oldKey(), e.newKey(), []string{"a"})
	if !errors.Is(err, ErrHasMatch) {
		t.Fatalf("err = %v, want ErrHasMatch", err)
	}
}

func TestPlanUnaffectedMatchFileIsIgnored(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config":        "Include conf.d/*\nHost a\n    IdentityFile ~/.ssh/id_rsa\n",
		"conf.d/m.conf": "Match host zzz\n    User x\n",
	})
	if _, err := e.load(t).PlanIdentityEdits(e.oldKey(), e.newKey(), []string{"a"}); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestManualInstructionsAppendBlock(t *testing.T) {
	msg := ManualInstructions([]Edit{{File: "/x/config", Line: 7, Kind: EditAppendBlock, Text: "Host a\n    IdentityFile ~/k"}})
	for _, want := range []string{"/x/config", "Host a", "    IdentityFile ~/k"} {
		if !strings.Contains(msg, want) {
			t.Errorf("ManualInstructions missing %q:\n%s", want, msg)
		}
	}
}

func TestApplyBacksUpAndRevertRestoresBytes(t *testing.T) {
	orig := "# personal\nHost a b\n\tIdentityFile ~/.ssh/id_rsa\n\nHost c\n  IdentityFile ~/.ssh/id_rsa\n  User me\n\nHost *.example.com\n  Port 2200\n"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a", "c", "web.example.com")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 3, Kind: EditInsertAfter, Text: "\tIdentityFile " + newKeyTilde},
		{File: e.root, Line: 6, Kind: EditInsertAfter, Text: "  IdentityFile " + newKeyTilde},
		{File: e.root, Line: 6, Kind: EditDelete, Text: "  IdentityFile ~/.ssh/id_rsa"},
		{File: e.root, Line: 10, Kind: EditAppendBlock, Text: "Host web.example.com\n    IdentityFile " + newKeyTilde},
	})

	backups, err := ApplyEdits(edits, testTS)
	if err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	backup := e.root + ".rossh-" + testTS
	if want := map[string]string{e.root: backup}; !reflect.DeepEqual(backups, want) {
		t.Fatalf("backups = %v, want %v", backups, want)
	}
	if b, err := os.ReadFile(backup); err != nil || string(b) != orig {
		t.Fatalf("backup = %q, %v; want original bytes", b, err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(backup); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup mode = %v, %v; want 0600", fi.Mode().Perm(), err)
		}
	}
	wantApplied := "# personal\nHost a b\n\tIdentityFile ~/.ssh/id_rsa\n\tIdentityFile " + newKeyTilde + "\n\nHost c\n  IdentityFile " + newKeyTilde + "\n  User me\n\nHost *.example.com\n  Port 2200\nHost web.example.com\n    IdentityFile " + newKeyTilde + "\n"
	if got := e.read(t, "config"); got != wantApplied {
		t.Fatalf("applied = %q\nwant      %q", got, wantApplied)
	}

	if err := RevertEdits(edits); err != nil {
		t.Fatalf("RevertEdits: %v", err)
	}
	if got := e.read(t, "config"); got != orig {
		t.Fatalf("reverted = %q\nwant       %q", got, orig)
	}
}

func TestApplyRefusesExistingBackup(t *testing.T) {
	orig := "Host a\n    IdentityFile ~/.ssh/id_rsa\n"
	e := newEditEnv(t, map[string]string{"config": orig, "config.rossh-" + testTS: "older backup"})
	if _, err := ApplyEdits(e.plan(t, "a"), testTS); err == nil {
		t.Fatal("ApplyEdits succeeded despite an existing backup")
	}
	if got := e.read(t, "config"); got != orig {
		t.Fatalf("config changed: %q", got)
	}
	if got := e.read(t, "config.rossh-"+testTS); got != "older backup" {
		t.Fatalf("existing backup overwritten: %q", got)
	}
}

func TestRevertToleratesLineShifts(t *testing.T) {
	orig := "Host a\n    HostName x\n    IdentityFile ~/.ssh/id_rsa\n    User u\n"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a")
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatal(err)
	}
	// The user edits the file after rossh: a new section on top and a line
	// inside the block. Revert must keep both.
	applied := e.read(t, "config")
	e.write(t, "config", "Host new\n    HostName n\n\n"+strings.Replace(applied, "    User u\n", "    User u\n    Port 2222\n", 1))

	if err := RevertEdits(edits); err != nil {
		t.Fatalf("RevertEdits: %v", err)
	}
	want := "Host new\n    HostName n\n\nHost a\n    HostName x\n    IdentityFile ~/.ssh/id_rsa\n    User u\n    Port 2222\n"
	if got := e.read(t, "config"); got != want {
		t.Fatalf("reverted = %q\nwant       %q", got, want)
	}
}

func TestApplyPreservesCRLF(t *testing.T) {
	orig := "Host a\r\n    IdentityFile ~/.ssh/id_rsa\r\n\r\nHost b\r\n    HostName y\r\n"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a", "b")
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatalf("ApplyEdits: %v", err)
	}
	want := "Host a\r\n    IdentityFile " + newKeyTilde + "\r\n\r\nHost b\r\n    HostName y\r\n    IdentityFile " + newKeyTilde + "\r\n"
	if got := e.read(t, "config"); got != want {
		t.Fatalf("applied = %q\nwant      %q", got, want)
	}
	if err := RevertEdits(edits); err != nil {
		t.Fatal(err)
	}
	if got := e.read(t, "config"); got != orig {
		t.Fatalf("reverted = %q, want %q", got, orig)
	}
}

func TestApplyWithoutTrailingNewline(t *testing.T) {
	orig := "Host a\n    HostName x"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a", "z")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
		{File: e.root, Line: 2, Kind: EditAppendBlock, Text: "Host z\n    IdentityFile " + newKeyTilde},
	})
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatal(err)
	}
	if got, want := e.read(t, "config"), "Host a\n    HostName x\n    IdentityFile "+newKeyTilde+"\nHost z\n    IdentityFile "+newKeyTilde; got != want {
		t.Fatalf("applied = %q, want %q", got, want)
	}
	if got := e.identityFilesAfter(t, "z"); !reflect.DeepEqual(got, []string{e.newKey()}) {
		t.Fatalf("z IdentityFiles = %v", got)
	}
	if err := RevertEdits(edits); err != nil {
		t.Fatal(err)
	}
	if got := e.read(t, "config"); got != orig {
		t.Fatalf("reverted = %q, want %q", got, orig)
	}
}

func TestApplyCreatesMissingRootConfig(t *testing.T) {
	e := newEditEnv(t, nil)
	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 0, Kind: EditAppendBlock, Text: "Host a\n    IdentityFile " + newKeyTilde},
	})
	backups, err := ApplyEdits(edits, testTS)
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) != 0 {
		t.Fatalf("backups = %v, want none for a new file", backups)
	}
	if got, want := e.read(t, "config"), "Host a\n    IdentityFile "+newKeyTilde+"\n"; got != want {
		t.Fatalf("config = %q, want %q", got, want)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(e.root); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
		}
	}
	if err := RevertEdits(edits); err != nil {
		t.Fatal(err)
	}
	if got := e.read(t, "config"); got != "" {
		t.Fatalf("reverted = %q, want empty", got)
	}
}

func TestApplyRejectsStaleEdits(t *testing.T) {
	orig := "Host a\n    IdentityFile ~/.ssh/id_rsa\n"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a")
	changed := "Host a\n    IdentityFile ~/.ssh/other\n"
	e.write(t, "config", changed)

	if _, err := ApplyEdits(edits, testTS); err == nil {
		t.Fatal("ApplyEdits succeeded on a changed file")
	}
	if got := e.read(t, "config"); got != changed {
		t.Fatalf("config modified: %q", got)
	}
	if _, err := os.Stat(e.root + ".rossh-" + testTS); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup written for a rejected apply: %v", err)
	}
	if _, err := ApplyEdits([]Edit{{File: e.root, Line: 9, Kind: EditInsertAfter, Text: "x"}}, testTS); err == nil {
		t.Fatal("ApplyEdits accepted an out-of-range anchor")
	}
}

func TestApplyKeepsModeAndSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks and Unix modes")
	}
	orig := "Host a\n    IdentityFile ~/.ssh/id_rsa\n"
	e := newEditEnv(t, nil)
	target := filepath.Join(e.home, "dotfiles", "ssh_config")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, e.root); err != nil {
		t.Fatal(err)
	}
	edits := e.plan(t, "a")
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(e.root); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("config is no longer a symlink: %v %v", fi.Mode(), err)
	}
	fi, err := os.Stat(target)
	if err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("target mode = %v, %v; want 0644", fi.Mode().Perm(), err)
	}
	if b, _ := os.ReadFile(target); !strings.Contains(string(b), newKeyTilde) {
		t.Fatalf("target not edited: %q", b)
	}
	if err := RevertEdits(edits); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != orig {
		t.Fatalf("reverted target = %q", b)
	}
}

// When the user has an identical copy of an inserted line elsewhere, revert
// removes the copy nearest to where rossh put it and leaves the other alone.
func TestRevertRemovesNearestCopyOfInsertedLine(t *testing.T) {
	orig := "Host b\n    HostName b\n    User u\n    Port 2201\n\nHost c\n    HostName c\n    User u\n    Port 2202\n\n" +
		"Host a\n    HostName x\n    IdentityFile ~/.ssh/id_rsa\n"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a")
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatal(err)
	}
	top := "Host w\n    IdentityFile " + newKeyTilde + "\n\n"
	e.write(t, "config", top+e.read(t, "config"))

	if err := RevertEdits(edits); err != nil {
		t.Fatal(err)
	}
	if got, want := e.read(t, "config"), top+orig; got != want {
		t.Fatalf("reverted = %q\nwant       %q", got, want)
	}
}

// Two lines naming the old key in one section get a single new line, and
// revert puts both old lines back in order whatever the order of the edits.
func TestPlanSeveralOldLinesInOneSection(t *testing.T) {
	orig := "Host a\n    IdentityFile ~/.ssh/id_rsa\n    IdentityFile %d/.ssh/id_rsa\n    User u\n"
	e := newEditEnv(t, map[string]string{"config": orig})
	edits := e.plan(t, "a")
	assertEdits(t, edits, []Edit{
		{File: e.root, Line: 2, Kind: EditInsertAfter, Text: "    IdentityFile " + newKeyTilde},
		{File: e.root, Line: 2, Kind: EditDelete, Text: "    IdentityFile ~/.ssh/id_rsa"},
		{File: e.root, Line: 3, Kind: EditDelete, Text: "    IdentityFile %d/.ssh/id_rsa"},
	})
	if _, err := ApplyEdits(edits, testTS); err != nil {
		t.Fatal(err)
	}
	if got, want := e.read(t, "config"), "Host a\n    IdentityFile "+newKeyTilde+"\n    User u\n"; got != want {
		t.Fatalf("applied = %q, want %q", got, want)
	}
	reversed := []Edit{edits[2], edits[1], edits[0]}
	if err := RevertEdits(reversed); err != nil {
		t.Fatal(err)
	}
	if got := e.read(t, "config"); got != orig {
		t.Fatalf("reverted = %q, want %q", got, orig)
	}
}

// A fragment Included from two files is checked against both: here only the
// second includer contains Match.
func TestPlanMatchInSecondIncluderReturnsErrHasMatch(t *testing.T) {
	e := newEditEnv(t, map[string]string{
		"config":     "Include frag.conf\nInclude other.conf\n",
		"other.conf": "Include frag.conf\nMatch host zzz\n    User x\n",
		"frag.conf":  "Host a\n    IdentityFile ~/.ssh/id_rsa\n",
	})
	c := e.load(t)
	if _, err := c.PlanIdentityEdits(e.oldKey(), e.newKey(), []string{"a"}); !errors.Is(err, ErrHasMatch) {
		t.Fatalf("err = %v, want ErrHasMatch", err)
	}
	if !c.Resolve("a").HasMatch {
		t.Fatal("Resolve(a).HasMatch = false, want true")
	}
}

// failWrites makes the n-th and later calls of writeFile (1-based) listed in
// fail return an error.
func failWrites(t *testing.T, fail ...int) {
	t.Helper()
	orig := writeFile
	calls := 0
	writeFile = func(path string, data []byte, mode os.FileMode) error {
		calls++
		for _, f := range fail {
			if calls == f {
				return errors.New("injected write failure")
			}
		}
		return orig(path, data, mode)
	}
	t.Cleanup(func() { writeFile = orig })
}

func TestApplyPartialFailure(t *testing.T) {
	rootOrig := "Include conf.d/*\nHost a\n    IdentityFile ~/.ssh/id_rsa\n"
	incOrig := "Host b\n    IdentityFile ~/.ssh/id_rsa\n"
	setup := func(t *testing.T) (*editEnv, []Edit) {
		e := newEditEnv(t, map[string]string{"config": rootOrig, "conf.d/b.conf": incOrig})
		edits := e.plan(t, "a", "b")
		if len(edits) != 4 || edits[0].File != e.root || edits[3].File != e.path("conf.d/b.conf") {
			t.Fatalf("unexpected plan %v", edits)
		}
		return e, edits
	}
	rootBackup := func(e *editEnv) string { return e.root + ".rossh-" + testTS }
	incBackup := func(e *editEnv) string { return e.path("conf.d/b.conf") + ".rossh-" + testTS }

	t.Run("restored", func(t *testing.T) {
		e, edits := setup(t)
		failWrites(t, 2) // the second file fails; restoring the first works
		backups, err := ApplyEdits(edits, testTS)
		if err == nil {
			t.Fatal("ApplyEdits succeeded")
		}
		var perr *PartialApplyError
		if errors.As(err, &perr) || len(backups) != 0 {
			t.Fatalf("err = %v, backups = %v; want a plain error and no backups", err, backups)
		}
		if e.read(t, "config") != rootOrig || e.read(t, "conf.d/b.conf") != incOrig {
			t.Fatal("files not restored")
		}
		for _, b := range []string{rootBackup(e), incBackup(e)} {
			if _, err := os.Stat(b); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("backup %s left behind: %v", b, err)
			}
		}
	})

	t.Run("restore fails", func(t *testing.T) {
		e, edits := setup(t)
		failWrites(t, 2, 3) // the second file fails, and so does restoring the first
		backups, err := ApplyEdits(edits, testTS)
		var perr *PartialApplyError
		if !errors.As(err, &perr) {
			t.Fatalf("err = %v, want *PartialApplyError", err)
		}
		want := map[string]string{e.root: rootBackup(e)}
		if !reflect.DeepEqual(perr.Unrestored, want) || !reflect.DeepEqual(backups, want) {
			t.Fatalf("Unrestored = %v, backups = %v; want %v", perr.Unrestored, backups, want)
		}
		for _, s := range []string{e.root, rootBackup(e)} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("error %q does not name %s", err, s)
			}
		}
		if b, err := os.ReadFile(rootBackup(e)); err != nil || string(b) != rootOrig {
			t.Fatalf("root backup = %q, %v; want original", b, err)
		}
		if e.read(t, "config") == rootOrig {
			t.Fatal("root config unexpectedly restored")
		}
		if e.read(t, "conf.d/b.conf") != incOrig {
			t.Fatal("second file changed")
		}
		if _, err := os.Stat(incBackup(e)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("backup of the untouched file left behind: %v", err)
		}
	})
}

func TestNamesIdentityFile(t *testing.T) {
	e := newEditEnv(t, map[string]string{"config": "" +
		"Host a\n    IdentityFile ~/.ssh/id_rsa\n\n" +
		"Host b\n    HostName y\n\n" +
		"Host c\n    IdentityFile ~/.ssh/%r_key\n    User id_rsa\n\n" +
		"Host *.lan\n    IdentityFile ~/.ssh/id_rsa\n"})
	c := e.load(t)
	for alias, want := range map[string]bool{
		"a":        true,  // named explicitly
		"b":        false, // relies on the default identities
		"c":        false, // names another file
		"x.lan":    true,  // named by a pattern block
		"unknown":  false,
		"other.io": false,
	} {
		if got := c.NamesIdentityFile(alias, e.oldKey()); got != want {
			t.Errorf("NamesIdentityFile(%q) = %v, want %v", alias, got, want)
		}
	}
}
