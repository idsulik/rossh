package app

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/gitprov"
	"github.com/idsulik/rossh/internal/keys"
)

// These tests run "Remove from account" through the real backend against
// the httptest GitHub API of accounts_test.go, with ~/.ssh and the data
// directory in temporary directories and tokens in memory.

// accountKeyList returns the key list of one account.
func (h *harness) accountKeyList(accountID string) AccountKeyList {
	h.t.Helper()
	ls, err := h.app.AccountKeys()
	if err != nil {
		h.t.Fatal(err)
	}
	for _, l := range ls {
		if l.AccountID == accountID {
			return l
		}
	}
	h.t.Fatalf("no key list for %s", accountID)
	return AccountKeyList{}
}

func keyByFP(t *testing.T, l AccountKeyList, fp string) gitprov.Key {
	t.Helper()
	for _, k := range l.Keys {
		if k.Fingerprint == fp {
			return k
		}
	}
	t.Fatalf("no key %s in %+v", fp, l.Keys)
	return gitprov.Key{}
}

func TestAccountKeysClassifiesKeys(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	// The new key of the rotation (the live id_ed25519) is on the account
	// too, and so is a key rossh does not know.
	_, newLine, _ := mustKey(t, h)
	h.api.mu.Lock()
	h.api.addLocked("This laptop", newLine)
	h.api.mu.Unlock()
	_, otherLine, otherFP := genKey(t)
	h.api.mu.Lock()
	h.api.addLocked("Somebody", otherLine)
	h.api.mu.Unlock()

	l := h.accountKeyList(v.Account.ID)
	if l.Error != "" || l.MatchError != "" || len(l.Keys) != 3 {
		t.Fatalf("key list = %+v", l)
	}
	if m := l.Matches[h.oldFP]; m.Class != core.AuditYoursElsewhere || m.FormerJobID != h.jobID || m.FormerJobAt.IsZero() {
		t.Fatalf("old key match = %+v", m)
	}
	if m := l.Matches[h.newFP]; m.Class != core.AuditYours || !strings.HasSuffix(m.LocalPath, "id_ed25519") {
		t.Fatalf("live key match = %+v", m)
	}
	if m := l.Matches[otherFP]; m.Class != core.AuditUnknown {
		t.Fatalf("unknown key match = %+v", m)
	}
	if k := keyByFP(t, l, h.oldFP); k.Type != "ed25519" || k.Bits != 256 {
		t.Fatalf("key type = %q %d", k.Type, k.Bits)
	}
}

func TestRemoveAccountKeyGuardsAndRecords(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	id := v.Account.ID
	_, newLine, _ := mustKey(t, h)
	h.api.mu.Lock()
	h.api.addLocked("This laptop", newLine)
	h.api.mu.Unlock()
	l := h.accountKeyList(id)
	oldKey, liveKey := keyByFP(t, l, h.oldFP), keyByFP(t, l, h.newFP)

	// The live local key is refused before the provider is asked.
	before := h.log.String()
	rem, err := h.app.RemoveAccountKey(id, liveKey.ID, liveKey.Fingerprint)
	if !gitprov.IsRefused(err) || rem.Outcome != gitprov.RemovalRefused || !strings.Contains(err.Error(), "id_ed25519") {
		t.Fatalf("live key: %+v, %v; want refused", rem, err)
	}
	if h.log.String() != before {
		t.Fatalf("the provider was contacted for a live key: %q", h.log.String())
	}

	// A stale ID: the old key's ID claimed with another fingerprint.
	rem, err = h.app.RemoveAccountKey(id, oldKey.ID, "SHA256:"+strings.Repeat("A", 43))
	if !gitprov.IsRefused(err) || rem.Outcome != gitprov.RemovalRefused {
		t.Fatalf("mismatched fingerprint: %+v, %v; want refused", rem, err)
	}
	if strings.Contains(h.log.String(), "delete") {
		t.Fatalf("a key was deleted: %s", h.log)
	}

	// The rotated-out key is removed, after a fresh listing.
	before = h.log.String()
	rem, err = h.app.RemoveAccountKey(id, oldKey.ID, oldKey.Fingerprint)
	if err != nil || rem.Outcome != gitprov.RemovalRemoved || rem.Title != "Laptop" {
		t.Fatalf("old key: %+v, %v", rem, err)
	}
	if got := strings.TrimSpace(strings.TrimPrefix(h.log.String(), before)); got != "list delete:"+oldKey.ID {
		t.Fatalf("operations = %q, want list then delete", got)
	}
	if h.api.fingerprints()[h.oldFP] || !h.api.fingerprints()[h.newFP] {
		t.Fatalf("keys left = %v", h.api.fingerprints())
	}

	// Again: the key is gone, which is not an error.
	rem, err = h.app.RemoveAccountKey(id, oldKey.ID, oldKey.Fingerprint)
	if err != nil || rem.Outcome != gitprov.RemovalAlreadyGone {
		t.Fatalf("again: %+v, %v", rem, err)
	}

	hist, err := h.app.KeyRemovals()
	if err != nil {
		t.Fatal(err)
	}
	var outcomes []string
	for _, r := range hist {
		outcomes = append(outcomes, r.Outcome)
		if r.AccountID != id || r.AccountName != "Work" || r.Provider != accounts.GitHub || r.At.IsZero() {
			t.Fatalf("record = %+v", r)
		}
	}
	if strings.Join(outcomes, " ") != "already_gone removed refused refused" {
		t.Fatalf("history outcomes (newest first) = %v", outcomes)
	}
	if hist[1].KeyTitle != "Laptop" || hist[1].Fingerprint != h.oldFP || hist[1].KeyID != oldKey.ID {
		t.Fatalf("removed record = %+v", hist[1])
	}
	h.assertNoToken(hist, rem)
}

func TestRemoveAccountKeyErrorsHideToken(t *testing.T) {
	h := newHarness(t)
	v := h.addAccount()
	l := h.accountKeyList(v.Account.ID)
	oldKey := keyByFP(t, l, h.oldFP)
	h.api.mu.Lock()
	h.api.failAll = true // error bodies quote the Authorization header
	h.api.mu.Unlock()
	rem, err := h.app.RemoveAccountKey(v.Account.ID, oldKey.ID, oldKey.Fingerprint)
	if err == nil || rem.Outcome != gitprov.RemovalFailed {
		t.Fatalf("RemoveAccountKey = %+v, %v; want failed", rem, err)
	}
	hist, _ := h.app.KeyRemovals()
	if len(hist) != 1 || hist[0].Outcome != "failed" || hist[0].Error == "" {
		t.Fatalf("history = %+v", hist)
	}
	h.assertNoToken(rem, err, hist)
}

func TestRemoveAccountKeyRefusesCloudAccountsAndMissingToken(t *testing.T) {
	h := newHarness(t)
	acc, err := h.r.Accounts.Save(accounts.Account{Provider: accounts.Hetzner, Name: "Cloud"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.RemoveAccountKey(acc.ID, "1", "SHA256:x"); err == nil || !strings.Contains(err.Error(), "cloud account") {
		t.Fatalf("cloud account: %v", err)
	}
	gh, err := h.r.Accounts.Save(accounts.Account{Provider: accounts.GitHub, Name: "No token", BaseURL: h.ts.URL}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.app.RemoveAccountKey(gh.ID, "1", h.oldFP); err == nil || !strings.Contains(err.Error(), "no token") {
		t.Fatalf("no token: %v", err)
	}
	if strings.Contains(h.log.String(), "delete") {
		t.Fatalf("a key was deleted: %s", h.log)
	}
}

func TestDemoRemoveAccountKey(t *testing.T) {
	d := newDemoBackend(func(string, any) {}, NewBroker(nil, nil), false)
	ctx := context.Background()
	ls, err := d.accountKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	find := func(accIdx int, title string) (string, gitprov.Key, core.KeyMatch) {
		l := ls[accIdx]
		for _, k := range l.Keys {
			if k.Title == title {
				return l.AccountID, k, l.Matches[k.Fingerprint]
			}
		}
		t.Fatalf("no demo key %q on account %d", title, accIdx)
		return "", gitprov.Key{}, core.KeyMatch{}
	}

	ghID, local, m := find(0, "MacBook Pro 2019")
	if m.Class != core.AuditYours {
		t.Fatalf("id_rsa match = %+v", m)
	}
	if rem, err := d.removeAccountKey(ctx, ghID, local.ID, local.Fingerprint); !gitprov.IsRefused(err) {
		t.Fatalf("live demo key: %+v, %v", rem, err)
	}
	_, old, m := find(0, "Workstation")
	if m.Class != core.AuditYoursElsewhere || m.FormerJobID == "" {
		t.Fatalf("old ed25519 match = %+v", m)
	}
	if rem, err := d.removeAccountKey(ctx, ghID, old.ID, old.Fingerprint); err != nil || rem.Outcome != gitprov.RemovalRemoved {
		t.Fatalf("rotated-out demo key: %+v, %v", rem, err)
	}
	glID, signing, _ := find(1, "Laptop (auth + signing)")
	if signing.UsageType != "auth_and_signing" || signing.LastUsedAt == nil || signing.ExpiresAt == nil {
		t.Fatalf("demo signing key = %+v", signing)
	}
	if rem, err := d.removeAccountKey(ctx, glID, signing.ID, signing.Fingerprint); !gitprov.IsRefused(err) {
		t.Fatalf("demo signing key: %+v, %v", rem, err)
	}
	hist, _ := d.keyRemovals()
	if len(hist) != 3 || hist[0].Outcome != "refused" || hist[1].Outcome != "removed" {
		t.Fatalf("demo history = %+v", hist)
	}
	if _, err := d.removeAccountKey(ctx, ls[2].AccountID, "{x}", "SHA256:x"); err == nil {
		t.Fatal("Bitbucket without a token was accepted")
	}
}

func TestOpenTokenPage(t *testing.T) {
	var opened []string
	a := &App{openURL: func(u string) error { opened = append(opened, u); return nil }}
	u, err := a.OpenTokenPage(accounts.GitHub, "https://ghe.example.com", gitprov.TokenGitHubClassic)
	if err != nil || u != "https://ghe.example.com/settings/tokens/new?description=rossh&scopes=admin%3Apublic_key" || len(opened) != 1 || opened[0] != u {
		t.Fatalf("OpenTokenPage = %q, %v (opened %v)", u, err, opened)
	}
	if _, err := a.OpenTokenPage(accounts.GitHub, "http://ghe.example.com", gitprov.TokenGitHubClassic); err == nil || len(opened) != 1 {
		t.Fatalf("an http base URL was opened: %v %v", err, opened)
	}
	a.openURL = func(string) error { return errors.New("no browser") }
	u, err = a.OpenTokenPage(accounts.Bitbucket, "", "")
	if err == nil || u != gitprov.BitbucketTokenPage {
		t.Fatalf("failed open = %q, %v; want the URL and an error", u, err)
	}
}

// mustKey returns the live key's authorized line and fingerprint.
func mustKey(t *testing.T, h *harness) (keys.LocalKey, string, string) {
	t.Helper()
	ks, err := keys.Scan(h.r.SSHDir)
	if err != nil || len(ks) != 1 {
		t.Fatalf("local keys = %v, %v", ks, err)
	}
	line := strings.Join(strings.Fields(ks[0].AuthorizedLine)[:2], " ")
	return ks[0], line, ks[0].Fingerprint
}

func genKey(t *testing.T) (string, string, string) {
	t.Helper()
	_, line, pub, err := keys.Generate(keys.KeyEd25519, 0, "someone", nil)
	if err != nil {
		t.Fatal(err)
	}
	return "", strings.TrimSpace(string(line)), ssh.FingerprintSHA256(pub)
}
