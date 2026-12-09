package accounts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreRoundTrip(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "accounts.json")}
	if list, err := s.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty store: %v, %v", list, err)
	}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	a, err := s.Save(Account{Provider: "GitHub", Name: " Work ", BaseURL: "https://GHE.example.com/"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.Provider != GitHub || a.Name != "Work" || a.BaseURL != "https://ghe.example.com" || !a.CreatedAt.Equal(now) {
		t.Fatalf("saved account = %+v", a)
	}
	if a.SecretKey() != "github:"+a.ID {
		t.Fatalf("SecretKey = %q", a.SecretKey())
	}

	a.Name = "Renamed"
	if _, err := s.Save(a, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(a.ID)
	if err != nil || got.Name != "Renamed" || !got.CreatedAt.Equal(now) {
		t.Fatalf("Get = %+v, %v", got, err)
	}

	a.Provider = GitLab
	if _, err := s.Save(a, now); err == nil {
		t.Fatal("changing the provider was accepted")
	}

	if err := s.Delete(a.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.List(); len(list) != 0 {
		t.Fatalf("after Delete: %v", list)
	}
	if fi, err := os.Stat(s.Path); err == nil && fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("accounts file mode = %v", fi.Mode().Perm())
	}
}

func TestFileHasNoTokenField(t *testing.T) {
	s := &Store{Path: filepath.Join(t.TempDir(), "accounts.json")}
	if _, err := s.Save(Account{Provider: Bitbucket, Username: "me@example.com"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(data)), "token") {
		t.Fatalf("accounts file mentions a token:\n%s", data)
	}
}

func TestNormalizeRejects(t *testing.T) {
	cases := map[string]Account{
		"unknown provider":    {Provider: "gitea"},
		"http base URL":       {Provider: GitLab, BaseURL: "http://git.example.com"},
		"credentials in URL":  {Provider: GitLab, BaseURL: "https://user:pw@git.example.com"},
		"query in URL":        {Provider: GitHub, BaseURL: "https://ghe.example.com/?x=1"},
		"bitbucket base URL":  {Provider: Bitbucket, BaseURL: "https://bitbucket.example.com", Username: "a@b.c"},
		"bitbucket no email":  {Provider: Bitbucket},
		"bad ssh host":        {Provider: GitLab, SSHHost: "git@example.com"},
		"bad ssh port":        {Provider: GitLab, SSHHost: "example.com:99999"},
		"multi-line name":     {Provider: GitHub, Name: "a\nb"},
		"name too long":       {Provider: GitHub, Name: strings.Repeat("x", MaxNameLength+1)},
		"base URL without ho": {Provider: GitHub, BaseURL: "https://"},
	}
	for name, a := range cases {
		if _, err := Normalize(a); err == nil {
			t.Errorf("%s: accepted %+v", name, a)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"git.example.com", "git.example.com", 0},
		{"Git.Example.com:2222", "git.example.com", 2222},
		{"[2001:db8::1]:22", "2001:db8::1", 22},
		{"[2001:db8::1]", "2001:db8::1", 0},
	}
	for _, c := range cases {
		h, p, err := SplitHostPort(c.in)
		if err != nil || h != c.host || p != c.port {
			t.Errorf("SplitHostPort(%q) = %q, %d, %v", c.in, h, p, err)
		}
	}
}

func TestTokenTargetChanged(t *testing.T) {
	base := Account{ID: "0123456789abcdef", Provider: GitHub, Name: "Work"}
	same := base
	same.Name, same.SSHHost = "Renamed", "ssh.github.com:443"
	if TokenTargetChanged(base, same) {
		t.Fatal("a new name or SSH host must not count as a new token target")
	}
	moved := base
	moved.BaseURL = "https://ghe.example.com"
	if !TokenTargetChanged(base, moved) {
		t.Fatal("a new base URL must count")
	}
	bb := Account{Provider: Bitbucket, Username: "a@example.com"}
	bb2 := bb
	bb2.Username = "b@example.com"
	if !TokenTargetChanged(bb, bb2) {
		t.Fatal("a new Bitbucket email must count")
	}
	other := base
	other.Provider = GitLab
	if !TokenTargetChanged(base, other) {
		t.Fatal("a new provider must count")
	}
}

func TestRemovalLogAppendListAndCap(t *testing.T) {
	l := &RemovalLog{Path: filepath.Join(t.TempDir(), "key-removals.json")}
	if list, err := l.List(); err != nil || len(list) != 0 {
		t.Fatalf("empty log: %v, %v", list, err)
	}
	at := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	r, err := l.Append(KeyRemoval{At: at, AccountID: "0123456789abcdef", Provider: GitHub, KeyID: "1", Fingerprint: "SHA256:a", Outcome: "removed"})
	if err != nil || r.ID == "" {
		t.Fatalf("Append = %+v, %v", r, err)
	}
	// Same second: the later record still lists first.
	if _, err := l.Append(KeyRemoval{At: at, AccountID: "0123456789abcdef", Provider: GitHub, KeyID: "2", Outcome: "refused"}); err != nil {
		t.Fatal(err)
	}
	list, err := l.List()
	if err != nil || len(list) != 2 || list[0].KeyID != "2" || list[1].KeyID != "1" {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if fi, err := os.Stat(l.Path); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("history file mode: %v, %v", fi, err)
	}
	for i := range MaxKeyRemovals + 5 {
		if _, err := l.Append(KeyRemoval{At: at.Add(time.Duration(i+1) * time.Second), KeyID: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	list, err = l.List()
	if err != nil || len(list) != MaxKeyRemovals {
		t.Fatalf("kept %d records, want %d (%v)", len(list), MaxKeyRemovals, err)
	}
}
