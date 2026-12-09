package gitprov

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
)

var fixedNow = func() time.Time { return time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC) }

// replaceFixture is a fake GitHub account holding the old key plus an
// unrelated key, a fake verifier sharing its operation log, and the keys.
type replaceFixture struct {
	gh      *fakeGitHub
	p       Provider
	v       *fakeVerifier
	log     *opLog
	oldK    testKey
	newK    testKey
	otherK  testKey
	oldID   string
	account accounts.Account
	records []Replacement
}

func newReplaceFixture(t *testing.T) *replaceFixture {
	t.Helper()
	log := &opLog{}
	gh, ts := newFakeGitHub(t, log)
	f := &replaceFixture{
		gh:      gh,
		p:       newTestGitHub(t, ts),
		log:     log,
		oldK:    newTestKey(t, "me@laptop"),
		newK:    newTestKey(t, "me@laptop rossh 2026-12-08"),
		otherK:  newTestKey(t, "ci"),
		account: githubAccount(ts),
	}
	f.v = &fakeVerifier{log: log, want: f.newK.fp, t: t}
	f.oldID = gh.addKey("Laptop", strings.Fields(f.oldK.line)[0]+" "+strings.Fields(f.oldK.line)[1])
	gh.addKey("CI deploy", f.otherK.line)
	return f
}

func (f *replaceFixture) request() ReplaceRequest {
	return ReplaceRequest{
		Account:        f.account,
		OldFingerprint: f.oldK.fp,
		NewPublicKey:   f.newK.line,
		NewSigner:      f.newK.signer,
		Now:            fixedNow,
		VerifyDelays:   []time.Duration{0, 0},
		Record: func(r Replacement) error {
			f.records = append(f.records, r)
			return nil
		},
	}
}

func (f *replaceFixture) states() []ReplaceState {
	var out []ReplaceState
	for _, r := range f.records {
		out = append(out, r.State)
	}
	return out
}

func TestReplaceAddsVerifiesThenDeletes(t *testing.T) {
	f := newReplaceFixture(t)
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != ReplaceDone || !rec.Verified || rec.Error != "" {
		t.Fatalf("result = %+v", rec)
	}
	if got, want := f.log.String(), "list add verify delete:"+f.oldID; got != want {
		t.Fatalf("operations = %q, want %q", got, want)
	}
	if got := f.states(); !slices.Equal(got, []ReplaceState{ReplaceAdding, ReplaceVerifying, ReplaceRemoving, ReplaceDone}) {
		t.Fatalf("recorded states = %v", got)
	}
	fps := f.gh.fingerprints()
	if slices.Contains(fps, f.oldK.fp) || !slices.Contains(fps, f.newK.fp) || !slices.Contains(fps, f.otherK.fp) {
		t.Fatalf("keys on the account afterwards: %v", fps)
	}
	if got := f.gh.titles(); !slices.Contains(got, "Laptop (rossh 2026-12-08)") {
		t.Fatalf("titles = %v", got)
	}
	if rec.OldTitle != "Laptop" || rec.NewTitle != "Laptop (rossh 2026-12-08)" || !slices.Equal(rec.OldKeyIDs, []string{f.oldID}) ||
		!slices.Equal(rec.RemovedKeyIDs, []string{f.oldID}) || rec.NewKeyID == "" {
		t.Fatalf("record = %+v", rec)
	}
	if rec.Endpoint != "git@127.0.0.1" {
		t.Fatalf("endpoint = %q", rec.Endpoint)
	}
	// The "adding" record is written before the key is added.
	if f.records[0].NewKeyID != "" {
		t.Fatalf("adding record already has a key ID: %+v", f.records[0])
	}
}

func TestReplaceVerifyFailureKeepsOldKey(t *testing.T) {
	f := newReplaceFixture(t)
	f.v.failures = 99
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != ReplacePartial || rec.Verified {
		t.Fatalf("result = %+v", rec)
	}
	if !strings.Contains(rec.Error, "old key was kept") {
		t.Fatalf("error = %q", rec.Error)
	}
	if got, want := f.log.String(), "list add verify verify verify"; got != want {
		t.Fatalf("operations = %q, want %q (three attempts, never a delete)", got, want)
	}
	fps := f.gh.fingerprints()
	if !slices.Contains(fps, f.oldK.fp) || !slices.Contains(fps, f.newK.fp) {
		t.Fatalf("both keys must stay on the account: %v", fps)
	}
	if last := f.records[len(f.records)-1]; last.State != ReplacePartial || last.NewKeyID == "" {
		t.Fatalf("last record = %+v", last)
	}
}

func TestReplacePermanentVerifyErrorIsNotRetried(t *testing.T) {
	f := newReplaceFixture(t)
	f.v.perm = true
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != ReplacePartial || f.v.calls != 1 {
		t.Fatalf("state %s after %d verifications", rec.State, f.v.calls)
	}
	if strings.Contains(f.log.String(), "delete") {
		t.Fatalf("deleted after a failed verification: %s", f.log)
	}
}

func TestReplaceVerifyRetrySucceeds(t *testing.T) {
	f := newReplaceFixture(t)
	f.v.failures = 1
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil || rec.State != ReplaceDone {
		t.Fatalf("result = %+v, %v", rec, err)
	}
	if got, want := f.log.String(), "list add verify verify delete:"+f.oldID; got != want {
		t.Fatalf("operations = %q, want %q", got, want)
	}
}

func TestReplaceRetryAfterPartialReusesNewKey(t *testing.T) {
	f := newReplaceFixture(t)
	f.v.failures = 99
	if rec, _ := Replace(context.Background(), f.p, f.v, f.request()); rec.State != ReplacePartial {
		t.Fatalf("first run: %s", rec.State)
	}
	f.v.failures = 0
	f.log.ops = nil
	f.records = nil
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil || rec.State != ReplaceDone {
		t.Fatalf("retry = %+v, %v", rec, err)
	}
	if got, want := f.log.String(), "list verify delete:"+f.oldID; got != want {
		t.Fatalf("operations = %q, want %q (no second add)", got, want)
	}
	if n := len(f.gh.fingerprints()); n != 2 {
		t.Fatalf("keys on the account: %d, want 2 (new and other)", n)
	}
}

func TestReplaceOldKeyNotOnAccount(t *testing.T) {
	f := newReplaceFixture(t)
	req := f.request()
	req.OldFingerprint = newTestKey(t, "x").fp
	rec, err := Replace(context.Background(), f.p, f.v, req)
	if err != nil || rec.State != ReplaceNotFound {
		t.Fatalf("result = %+v, %v", rec, err)
	}
	if got := f.log.String(); got != "list" {
		t.Fatalf("operations = %q", got)
	}
}

func TestReplaceAddFailureChangesNothing(t *testing.T) {
	f := newReplaceFixture(t)
	f.gh.failAdd = http.StatusUnprocessableEntity
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != ReplaceFailed || f.v.calls != 0 {
		t.Fatalf("result = %+v, verifications %d", rec, f.v.calls)
	}
	if got := f.log.String(); got != "list add" {
		t.Fatalf("operations = %q", got)
	}
	if strings.Contains(rec.Error, testToken) {
		t.Fatalf("the error quotes the token: %q", rec.Error)
	}
	if !strings.Contains(rec.Error, "[redacted]") {
		t.Fatalf("expected the echoed token to be redacted: %q", rec.Error)
	}
}

func TestReplaceDeleteFailureIsPartial(t *testing.T) {
	f := newReplaceFixture(t)
	f.gh.failDelete = http.StatusForbidden
	rec, err := Replace(context.Background(), f.p, f.v, f.request())
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != ReplacePartial || !rec.Verified || len(rec.RemovedKeyIDs) != 0 {
		t.Fatalf("result = %+v", rec)
	}
	if strings.Contains(rec.Error, testToken) {
		t.Fatalf("the error quotes the token: %q", rec.Error)
	}
}

func TestReplaceStopsWhenRecordFails(t *testing.T) {
	f := newReplaceFixture(t)
	req := f.request()
	boom := errors.New("disk full")
	req.Record = func(r Replacement) error {
		if r.State == ReplaceRemoving {
			return boom
		}
		return nil
	}
	_, err := Replace(context.Background(), f.p, f.v, req)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the record error", err)
	}
	if strings.Contains(f.log.String(), "delete") {
		t.Fatalf("deleted without a recorded removing state: %s", f.log)
	}
	if !slices.Contains(f.gh.fingerprints(), f.oldK.fp) {
		t.Fatal("old key gone")
	}
}

func TestReplaceRejectsMismatchedSigner(t *testing.T) {
	f := newReplaceFixture(t)
	req := f.request()
	req.NewSigner = f.otherK.signer
	if _, err := Replace(context.Background(), f.p, f.v, req); err == nil {
		t.Fatal("accepted a signer that is not the new key")
	}
	req = f.request()
	req.OldFingerprint = f.newK.fp
	if _, err := Replace(context.Background(), f.p, f.v, req); err == nil {
		t.Fatal("accepted old == new")
	}
	if len(f.log.get()) != 0 {
		t.Fatalf("contacted the provider: %s", f.log)
	}
}

func TestReplaceKeepsOldGitLabSigningKey(t *testing.T) {
	log := &opLog{}
	gl, ts := newFakeGitLab(t, log)
	oldK, newK := newTestKey(t, "old"), newTestKey(t, "new")
	oldID := gl.add("Laptop", oldK.line, gitlabAuthAndSigning)
	p, err := New(gitlabAccount(ts), testToken, ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	v := &fakeVerifier{log: log, want: newK.fp, t: t}
	rec, err := Replace(context.Background(), p, v, ReplaceRequest{
		Account: gitlabAccount(ts), OldFingerprint: oldK.fp, NewPublicKey: newK.line, NewSigner: newK.signer,
		Now: fixedNow, VerifyDelays: []time.Duration{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.State != ReplacePartial || !rec.Verified || !strings.Contains(rec.Error, "signing") {
		t.Fatalf("result = %+v", rec)
	}
	if got := log.String(); got != "list add verify" {
		t.Fatalf("operations = %q", got)
	}
	if gl.usage(oldID) != gitlabAuthAndSigning {
		t.Fatal("old signing key changed")
	}
	if got := gl.lastUsage(); got != "auth" {
		t.Fatalf("new key usage_type = %q, want auth", got)
	}
}

func TestReplacementJSONHasNoToken(t *testing.T) {
	f := newReplaceFixture(t)
	f.gh.failDelete = http.StatusInternalServerError
	rec, _ := Replace(context.Background(), f.p, f.v, f.request())
	all := append(f.records, rec)
	data, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), testToken) {
		t.Fatalf("records contain the token: %s", data)
	}
}

func TestNewTitle(t *testing.T) {
	now := fixedNow()
	cases := map[string]string{
		"Laptop":                      "Laptop (rossh 2026-12-08)",
		"Laptop (rossh 2025-01-01)":   "Laptop (rossh 2026-12-08)",
		"":                            "rossh 2026-12-08",
		"  spaced  ":                  "spaced (rossh 2026-12-08)",
		strings.Repeat("x", 300):      strings.Repeat("x", maxTitleBase) + " (rossh 2026-12-08)",
		"(rossh 2024-02-02)":          "rossh 2026-12-08",
		"Work (rossh 2024-02-02) old": "Work (rossh 2024-02-02) old (rossh 2026-12-08)",
	}
	for in, want := range cases {
		if got := NewTitle(in, now); got != want {
			t.Errorf("NewTitle(%q) = %q, want %q", in, got, want)
		}
	}
}
