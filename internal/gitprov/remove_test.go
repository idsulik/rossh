package gitprov

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/idsulik/rossh/internal/accounts"
)

// noLocal is a Live func for a machine without the key.
func noLocal(string) (string, bool, error) { return "", false, nil }

// assertNoToken fails if the removal or the error carries the token.
func assertNoTokenIn(t *testing.T, rem Removal, err error) {
	t.Helper()
	b, _ := json.Marshal(rem)
	if strings.Contains(string(b), testToken) {
		t.Errorf("removal record contains the token: %s", b)
	}
	if err != nil && strings.Contains(err.Error(), testToken) {
		t.Errorf("error contains the token: %v", err)
	}
}

func TestRemoveKeyGitHubRelistsThenDeletes(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	a, b := newTestKey(t, "a"), newTestKey(t, "b")
	gh.addKey("Keep", a.line)
	id := gh.addKey("Old laptop", b.line)
	p := newTestGitHub(t, ts)

	rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: id, Fingerprint: b.fp, Live: noLocal})
	if err != nil {
		t.Fatal(err)
	}
	if rem.Outcome != RemovalRemoved || rem.Title != "Old laptop" || rem.KeyID != id || rem.Fingerprint != b.fp {
		t.Fatalf("removal = %+v", rem)
	}
	if got := log.String(); got != "list delete:"+id {
		t.Fatalf("operations = %q, want a fresh list before the delete", got)
	}
	if fps := gh.fingerprints(); len(fps) != 1 || fps[0] != a.fp {
		t.Fatalf("keys left = %v", fps)
	}
	if gh.badAuth != 0 {
		t.Fatalf("%d requests without the token", gh.badAuth)
	}
}

func TestRemoveKeyRotationExceptionsAreNarrow(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	staged, other := newTestKey(t, "staged"), newTestKey(t, "other")
	stagedID := gh.addKey("New (rossh)", staged.line)
	otherID := gh.addKey("Other", other.line)
	p := newTestGitHub(t, ts)
	// Both keys are local: the staged key of a rotation and another key.
	live := func(fp string) (string, bool, error) {
		switch fp {
		case staged.fp:
			return "/home/me/.ssh/id_ed25519.rossh-new", true, nil
		case other.fp:
			return "/home/me/.ssh/id_other", true, nil
		}
		return "", false, nil
	}
	ctx := context.Background()
	for _, req := range []RemoveRequest{
		{KeyID: stagedID, Fingerprint: staged.fp, Live: live},                       // as in Settings
		{KeyID: otherID, Fingerprint: other.fp, Live: live, OwnNewKey: staged.fp},   // exception for another key
		{KeyID: otherID, Fingerprint: other.fp, Live: live, ReplacedKey: staged.fp}, // likewise
		{KeyID: stagedID, Fingerprint: staged.fp, OwnNewKey: staged.fp},             // still needs Live
	} {
		if rem, err := RemoveKey(ctx, p, req); !IsRefused(err) || rem.Outcome != RemovalRefused {
			t.Fatalf("%+v: %+v, %v; want refused", req, rem, err)
		}
	}
	if log.String() != "" || len(gh.fingerprints()) != 2 {
		t.Fatalf("a refused removal reached the provider: %q", log)
	}
	// The exception lets exactly its own key through, behind the other
	// guards (a fresh listing first).
	rem, err := RemoveKey(ctx, p, RemoveRequest{KeyID: stagedID, Fingerprint: staged.fp, Live: live, OwnNewKey: staged.fp})
	if err != nil || rem.Outcome != RemovalRemoved {
		t.Fatalf("own new key: %+v, %v", rem, err)
	}
	if got := log.String(); got != "list delete:"+stagedID {
		t.Fatalf("operations = %q", got)
	}
}

func TestRemoveKeyRefusesLiveLocalKeyWithoutContactingProvider(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	k := newTestKey(t, "mine")
	id := gh.addKey("This laptop", k.line)
	p := newTestGitHub(t, ts)

	live := func(fp string) (string, bool, error) {
		if fp == k.fp {
			return "/home/me/.ssh/id_ed25519", true, nil
		}
		return "", false, nil
	}
	rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: id, Fingerprint: k.fp, Live: live})
	if !IsRefused(err) || rem.Outcome != RemovalRefused || !strings.Contains(err.Error(), "id_ed25519") {
		t.Fatalf("RemoveKey = %+v, %v; want a refusal naming the local key", rem, err)
	}
	if log.String() != "" {
		t.Fatalf("the provider was contacted: %s", log)
	}
	if len(gh.fingerprints()) != 1 {
		t.Fatal("the key was deleted")
	}
}

func TestRemoveKeyRefusesWhenLocalKeysCannotBeRead(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	k := newTestKey(t, "x")
	id := gh.addKey("x", k.line)
	p := newTestGitHub(t, ts)
	broken := func(string) (string, bool, error) { return "", false, errors.New("permission denied") }
	for _, req := range []RemoveRequest{
		{KeyID: id, Fingerprint: k.fp, Live: broken},
		{KeyID: id, Fingerprint: k.fp}, // no Live at all
		{KeyID: id, Live: noLocal},     // no fingerprint
		{Fingerprint: k.fp, Live: noLocal},
	} {
		rem, err := RemoveKey(context.Background(), p, req)
		if !IsRefused(err) || rem.Outcome != RemovalRefused {
			t.Fatalf("RemoveKey(%+v) = %+v, %v; want refused", req, rem, err)
		}
	}
	if strings.Contains(log.String(), "delete") {
		t.Fatalf("a key was deleted: %s", log)
	}
}

func TestRemoveKeyRefusesFingerprintMismatchAfterRelist(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	a, b := newTestKey(t, "a"), newTestKey(t, "b")
	idA := gh.addKey("A", a.line)
	gh.addKey("B", b.line)
	p := newTestGitHub(t, ts)

	// The ID now names key A, but the caller listed it as key B (a stale
	// or reused ID).
	rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: idA, Fingerprint: b.fp, Live: noLocal})
	if !IsRefused(err) || rem.Outcome != RemovalRefused || !strings.Contains(err.Error(), a.fp) {
		t.Fatalf("RemoveKey = %+v, %v; want a refusal", rem, err)
	}
	if got := log.String(); got != "list" {
		t.Fatalf("operations = %q, want only the list", got)
	}
	if len(gh.fingerprints()) != 2 {
		t.Fatal("a key was deleted")
	}
}

func TestRemoveKeyAlreadyGone(t *testing.T) {
	t.Run("missing from the new listing", func(t *testing.T) {
		log := &opLog{}
		_, ts := newFakeGitHub(t, log)
		p := newTestGitHub(t, ts)
		k := newTestKey(t, "gone")
		rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: "4242", Fingerprint: k.fp, Live: noLocal})
		if err != nil || rem.Outcome != RemovalAlreadyGone {
			t.Fatalf("RemoveKey = %+v, %v", rem, err)
		}
		if strings.Contains(log.String(), "delete") {
			t.Fatalf("deleted a key that was not listed: %s", log)
		}
	})
	t.Run("404 on delete", func(t *testing.T) {
		log := &opLog{}
		gh, ts := newFakeGitHub(t, log)
		gh.goneOnDelete = true
		k := newTestKey(t, "raced")
		id := gh.addKey("Raced", k.line)
		p := newTestGitHub(t, ts)
		rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: id, Fingerprint: k.fp, Live: noLocal})
		if err != nil || rem.Outcome != RemovalAlreadyGone || rem.Title != "Raced" {
			t.Fatalf("RemoveKey = %+v, %v; want already gone", rem, err)
		}
		if got := log.String(); got != "list delete:"+id+" list" {
			t.Fatalf("operations = %q", got)
		}
	})
	t.Run("404 but still listed", func(t *testing.T) {
		// GitHub answers 404 when the token lacks the permission.
		log := &opLog{}
		gh, ts := newFakeGitHub(t, log)
		gh.failDelete = http.StatusNotFound
		k := newTestKey(t, "kept")
		id := gh.addKey("Kept", k.line)
		p := newTestGitHub(t, ts)
		rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: id, Fingerprint: k.fp, Live: noLocal})
		if err == nil || rem.Outcome != RemovalFailed || !strings.Contains(err.Error(), "still on the account") {
			t.Fatalf("RemoveKey = %+v, %v; want failed", rem, err)
		}
		assertNoTokenIn(t, rem, err)
	})
}

func TestRemoveKeyFailureNeverCarriesToken(t *testing.T) {
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	gh.failDelete = http.StatusInternalServerError // the body quotes the token
	k := newTestKey(t, "k")
	id := gh.addKey("K", k.line)
	p := newTestGitHub(t, ts)
	rem, err := RemoveKey(context.Background(), p, RemoveRequest{KeyID: id, Fingerprint: k.fp, Live: noLocal})
	if err == nil || rem.Outcome != RemovalFailed || rem.Error == "" {
		t.Fatalf("RemoveKey = %+v, %v; want failed", rem, err)
	}
	assertNoTokenIn(t, rem, err)
}

func TestRemoveKeyGitLab(t *testing.T) {
	log := &opLog{}
	gl, ts := newFakeGitLab(t, log)
	auth, both, signing, old := newTestKey(t, "auth"), newTestKey(t, "both"), newTestKey(t, "signing"), newTestKey(t, "old")
	authID := gl.add("auth", auth.line, "auth")
	bothID := gl.add("both", both.line, gitlabAuthAndSigning)
	signingID := gl.add("signing", signing.line, gitlabSigning)
	oldID := gl.add("old gitlab", old.line, "")
	p, err := New(gitlabAccount(ts), testToken, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	rem, err := RemoveKey(ctx, p, RemoveRequest{KeyID: bothID, Fingerprint: both.fp, Live: noLocal})
	if !IsRefused(err) || rem.Outcome != RemovalRefused || !strings.Contains(err.Error(), "sign") {
		t.Fatalf("auth_and_signing: %+v, %v; want refused", rem, err)
	}
	// A signing-only key is never listed, so it is never deleted.
	rem, err = RemoveKey(ctx, p, RemoveRequest{KeyID: signingID, Fingerprint: signing.fp, Live: noLocal})
	if err != nil || rem.Outcome != RemovalAlreadyGone {
		t.Fatalf("signing: %+v, %v", rem, err)
	}
	if strings.Contains(log.String(), "delete") {
		t.Fatalf("a signing key was deleted: %s", log)
	}
	if gl.usage(bothID) != gitlabAuthAndSigning || gl.usage(signingID) != gitlabSigning {
		t.Fatal("signing keys changed")
	}

	for _, c := range []struct{ id, fp string }{{authID, auth.fp}, {oldID, old.fp}} {
		rem, err = RemoveKey(ctx, p, RemoveRequest{KeyID: c.id, Fingerprint: c.fp, Live: noLocal})
		if err != nil || rem.Outcome != RemovalRemoved {
			t.Fatalf("remove %s: %+v, %v", c.id, rem, err)
		}
		if !strings.Contains(log.String(), "delete:"+c.id) {
			t.Fatalf("no delete of %s: %s", c.id, log)
		}
	}
	if gl.badAuth != 0 {
		t.Fatalf("%d requests without the token", gl.badAuth)
	}
}

func TestRemoveKeyBitbucket(t *testing.T) {
	log := &opLog{}
	f := &fakeBitbucket{log: log}
	ts := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	defer ts.Close()
	a, b := newTestKey(t, "a"), newTestKey(t, "b")
	f.keys = []bitbucketKey{
		{UUID: "{11111111-0000-0000-0000-000000000001}", Key: a.line, Label: "first"},
		{UUID: "{11111111-0000-0000-0000-000000000002}", Key: b.line, Label: "second"},
	}
	p, err := newBitbucket(ts.URL+"/2.0", "me@example.com", testToken, Endpoint{Host: "bitbucket.org", User: "git"}, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	id := "{11111111-0000-0000-0000-000000000002}"
	rem, err := RemoveKey(ctx, p, RemoveRequest{KeyID: id, Fingerprint: b.fp, Live: noLocal})
	if err != nil || rem.Outcome != RemovalRemoved || rem.Title != "second" {
		t.Fatalf("RemoveKey = %+v, %v", rem, err)
	}
	if !strings.HasSuffix(log.String(), "list delete:"+id) {
		t.Fatalf("operations = %q", log)
	}
	// Removing it again: no longer listed.
	rem, err = RemoveKey(ctx, p, RemoveRequest{KeyID: id, Fingerprint: b.fp, Live: noLocal})
	if err != nil || rem.Outcome != RemovalAlreadyGone {
		t.Fatalf("again: %+v, %v", rem, err)
	}
	if f.badAuth != 0 {
		t.Fatalf("%d requests without the right credentials", f.badAuth)
	}
}

func TestTokenPageURL(t *testing.T) {
	desc := "Used+by+rossh+to+list%2C+add+and+remove+the+SSH+keys+of+your+account"
	cases := []struct {
		p    accounts.Provider
		base string
		t    TokenType
		want string
	}{
		{accounts.GitHub, "", TokenGitHubFineGrained, "https://github.com/settings/personal-access-tokens/new?name=rossh&description=" + desc + "&expires_in=90&keys=write"},
		{accounts.GitHub, "", "", "https://github.com/settings/personal-access-tokens/new?name=rossh&description=" + desc + "&expires_in=90&keys=write"},
		{accounts.GitHub, "", TokenGitHubClassic, "https://github.com/settings/tokens/new?description=rossh&scopes=admin%3Apublic_key"},
		{accounts.GitHub, "https://GHE.example.com/", TokenGitHubClassic, "https://ghe.example.com/settings/tokens/new?description=rossh&scopes=admin%3Apublic_key"},
		{accounts.GitHub, "https://ghe.example.com/api/v3", TokenGitHubFineGrained, "https://ghe.example.com/settings/personal-access-tokens/new?name=rossh&description=" + desc + "&expires_in=90&keys=write"},
		{accounts.GitLab, "", TokenGitLabPersonal, "https://gitlab.com/-/user_settings/personal_access_tokens?name=rossh&description=" + desc + "&scopes=api"},
		{accounts.GitLab, "https://git.example.com/gitlab", TokenGitLabPersonal, "https://git.example.com/gitlab/-/user_settings/personal_access_tokens?name=rossh&description=" + desc + "&scopes=api"},
		{accounts.GitLab, "https://git.example.com/api/v4", TokenGitLabFineGrained, "https://git.example.com/-/user_settings/personal_access_tokens/granular/new"},
		{accounts.GitLab, "", "", "https://gitlab.com/-/user_settings/personal_access_tokens/granular/new"},
		{accounts.Bitbucket, "", TokenBitbucketAPI, "https://id.atlassian.com/manage-profile/security/api-tokens"},
	}
	for _, c := range cases {
		got, err := TokenPageURL(c.p, c.base, c.t)
		if err != nil || got != c.want {
			t.Errorf("TokenPageURL(%s, %q, %s) = %q, %v\n want %q", c.p, c.base, c.t, got, err, c.want)
		}
	}
	for _, c := range []struct {
		p    accounts.Provider
		base string
		t    TokenType
	}{
		{accounts.GitHub, "http://ghe.example.com", TokenGitHubClassic},
		{accounts.GitHub, "https://user:pw@ghe.example.com", TokenGitHubClassic},
		{accounts.GitHub, "https://ghe.example.com?x=1", TokenGitHubClassic},
		{accounts.GitHub, "javascript:alert(1)", TokenGitHubClassic},
		{accounts.GitHub, "", TokenGitLabPersonal},
		{accounts.Bitbucket, "https://bitbucket.example.com", TokenBitbucketAPI},
		{accounts.Hetzner, "", ""},
	} {
		if got, err := TokenPageURL(c.p, c.base, c.t); err == nil {
			t.Errorf("TokenPageURL(%s, %q, %s) = %q, want an error", c.p, c.base, c.t, got)
		}
	}
}
