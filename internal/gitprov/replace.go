package gitprov

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/accounts"
)

// ReplaceState is where the replacement of a key on one account stands.
type ReplaceState string

const (
	// ReplaceAdding: the new key is being added. Seen only while running
	// or after an interruption.
	ReplaceAdding ReplaceState = "adding"
	// ReplaceVerifying: the new key is on the account and is being
	// verified over SSH. The old key is still there.
	ReplaceVerifying ReplaceState = "verifying"
	// ReplaceRemoving: the new key was verified and the old key is being
	// removed.
	ReplaceRemoving ReplaceState = "removing"
	// ReplaceDone: the new key is on the account and works, and the old
	// key is gone.
	ReplaceDone ReplaceState = "done"
	// ReplacePartial: the new key was added but the old key was kept,
	// because the new key could not be verified or the old key could not
	// be removed (Error says which). Running Replace again is safe.
	ReplacePartial ReplaceState = "partial"
	// ReplaceFailed: the keys could not be listed or the new key could not
	// be added. The old key is untouched.
	ReplaceFailed ReplaceState = "failed"
	// ReplaceNotFound: the old key is not on the account; nothing was
	// changed.
	ReplaceNotFound ReplaceState = "not_found"
)

// Replacement records the replacement of a rotated key on one provider
// account. It is stored in the rotation job. It holds IDs, titles and
// fingerprints only, never a token.
type Replacement struct {
	AccountID   string            `json:"accountId"`
	Provider    accounts.Provider `json:"provider"`
	AccountName string            `json:"accountName"`
	// Endpoint is the SSH endpoint the new key was verified against.
	Endpoint       string       `json:"endpoint"`
	State          ReplaceState `json:"state"`
	OldFingerprint string       `json:"oldFingerprint"`
	NewFingerprint string       `json:"newFingerprint"`
	// OldKeyIDs are the provider IDs of the old key's entries on the
	// account; RemovedKeyIDs those that were deleted.
	OldKeyIDs     []string `json:"oldKeyIds,omitempty"`
	RemovedKeyIDs []string `json:"removedKeyIds,omitempty"`
	OldTitle      string   `json:"oldTitle,omitempty"`
	// NewKeyID and NewTitle describe the new key's entry once added.
	NewKeyID string `json:"newKeyId,omitempty"`
	NewTitle string `json:"newTitle,omitempty"`
	// Verified is set once an SSH login with only the new key succeeded.
	Verified bool `json:"verified"`
	// Error explains a Partial, Failed or NotFound state.
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Clone returns a deep copy of r.
func (r Replacement) Clone() Replacement {
	r.OldKeyIDs = append([]string(nil), r.OldKeyIDs...)
	r.RemovedKeyIDs = append([]string(nil), r.RemovedKeyIDs...)
	return r
}

// Verifier proves that a provider's SSH endpoint accepts a key.
type Verifier interface {
	// VerifyKey returns nil only if an SSH login to ep authenticated with
	// signer alone succeeded. Errors that retrying cannot fix, such as a
	// host key problem, are marked with Permanent.
	VerifyKey(ctx context.Context, ep Endpoint, signer ssh.Signer) error
}

type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

// Permanent marks a verification error that retrying will not fix.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &permanentError{err}
}

// IsPermanent reports whether err was marked with Permanent.
func IsPermanent(err error) bool {
	var p *permanentError
	return errors.As(err, &p)
}

// DefaultVerifyDelays are the waits before the second and third
// verification attempts: a provider may take a moment before a newly added
// key is accepted over SSH.
var DefaultVerifyDelays = []time.Duration{2 * time.Second, 5 * time.Second}

// ReplaceRequest asks to replace a rotated key on one account.
type ReplaceRequest struct {
	Account accounts.Account
	// OldFingerprint is the SHA256 fingerprint of the key being replaced.
	OldFingerprint string
	// NewPublicKey is the new key in authorized_keys form.
	NewPublicKey string
	// NewSigner is the new private key. Verification authenticates with
	// it and nothing else.
	NewSigner ssh.Signer
	// Now is the time used for the new key's title and the record.
	Now func() time.Time
	// Record, if set, is called with the record before each change on the
	// account and with the outcome. If it fails, Replace stops right
	// there (the account is always left with a working key) and returns
	// the error.
	Record func(Replacement) error
	// VerifyDelays are the waits between verification attempts; nil means
	// DefaultVerifyDelays, an empty non-nil slice a single attempt.
	VerifyDelays []time.Duration
}

var titleSuffix = regexp.MustCompile(`\s*\(rossh \d{4}-\d{2}-\d{2}\)$`)

// maxTitleBase bounds the part of a title taken from the old key, so the
// new title stays within every provider's limit.
const maxTitleBase = 180

// NewTitle returns the title for the new key: the old key's title without a
// previous " (rossh YYYY-MM-DD)" suffix, followed by " (rossh <date>)" with
// the date in UTC.
func NewTitle(oldTitle string, now time.Time) string {
	base := strings.TrimSpace(titleSuffix.ReplaceAllString(strings.TrimSpace(oldTitle), ""))
	if r := []rune(base); len(r) > maxTitleBase {
		base = strings.TrimSpace(string(r[:maxTitleBase]))
	}
	tag := "rossh " + now.UTC().Format("2006-01-02")
	if base == "" {
		return tag
	}
	return base + " (" + tag + ")"
}

// Replace replaces the old key with the new one on the account behind p:
//
//  1. list the account's keys; stop (NotFound) if the old key is not there;
//  2. add the new key with the old key's title plus " (rossh <date>)",
//     unless it is already there (a retry);
//  3. verify: an SSH login to the provider's endpoint with only the new
//     key must succeed;
//  4. only then delete the old key's entries.
//
// If verification fails the new key stays, the old key is kept and the
// result is Partial. The outcome is returned in the Replacement; the error
// is non-nil only when the request is invalid or Record failed.
func Replace(ctx context.Context, p Provider, v Verifier, req ReplaceRequest) (Replacement, error) {
	newLine := strings.TrimSpace(req.NewPublicKey)
	_, newFP := parsePublicKey(newLine)
	switch {
	case newFP == "":
		return Replacement{}, errors.New("the new public key is not valid")
	case req.NewSigner == nil || ssh.FingerprintSHA256(req.NewSigner.PublicKey()) != newFP:
		return Replacement{}, errors.New("the new private key does not match the new public key")
	case req.OldFingerprint == "" || req.OldFingerprint == newFP:
		return Replacement{}, errors.New("the old key must be a different key")
	case p == nil || v == nil:
		return Replacement{}, errors.New("gitprov: Replace needs a provider and a verifier")
	}
	now := req.Now
	if now == nil {
		now = time.Now
	}
	ep := p.SSHEndpoint()
	rec := Replacement{
		AccountID:      req.Account.ID,
		Provider:       req.Account.Provider,
		AccountName:    req.Account.Label(),
		Endpoint:       ep.String(),
		OldFingerprint: req.OldFingerprint,
		NewFingerprint: newFP,
	}
	record := func(state ReplaceState, msg string) error {
		rec.State, rec.Error = state, msg
		rec.UpdatedAt = now().UTC()
		if req.Record == nil {
			return nil
		}
		return req.Record(rec.Clone())
	}
	// finish records a final state; its error is Replace's error.
	finish := func(state ReplaceState, msg string) (Replacement, error) {
		err := record(state, msg)
		return rec.Clone(), err
	}

	keys, err := p.ListKeys(ctx)
	if err != nil {
		return finish(ReplaceFailed, "Could not list the account's SSH keys: "+err.Error())
	}
	var olds []Key
	var existing *Key
	for i, k := range keys {
		switch k.Fingerprint {
		case req.OldFingerprint:
			olds = append(olds, k)
		case newFP:
			if existing == nil {
				existing = &keys[i]
			}
		}
	}
	if len(olds) == 0 {
		if existing != nil {
			// Replaced before (for example, the outcome was not saved).
			rec.NewKeyID, rec.NewTitle = existing.ID, existing.Title
			return finish(ReplaceDone, "")
		}
		return finish(ReplaceNotFound, "The old key is not on this account.")
	}
	for _, k := range olds {
		rec.OldKeyIDs = append(rec.OldKeyIDs, k.ID)
	}
	rec.OldTitle = olds[0].Title

	if existing != nil {
		rec.NewKeyID, rec.NewTitle = existing.ID, existing.Title
	} else {
		rec.NewTitle = NewTitle(rec.OldTitle, now())
		if err := record(ReplaceAdding, ""); err != nil {
			return rec.Clone(), err
		}
		k, err := p.AddKey(ctx, rec.NewTitle, newLine)
		if err != nil {
			return finish(ReplaceFailed, "Could not add the new key: "+err.Error()+". The old key was kept.")
		}
		rec.NewKeyID = k.ID
		if k.Title != "" {
			rec.NewTitle = k.Title
		}
	}

	if err := record(ReplaceVerifying, ""); err != nil {
		return rec.Clone(), err
	}
	if err := verify(ctx, v, ep, req.NewSigner, req.VerifyDelays); err != nil {
		return finish(ReplacePartial, fmt.Sprintf(
			"The new key was added, but an SSH login to %s with it did not succeed: %v. The old key was kept. Retry, or remove the old key on %s yourself once the new key works.",
			ep, err, req.Account.Provider.Label()))
	}
	rec.Verified = true

	// Nothing is deleted before this point: the new key is proven to work.
	for _, k := range olds {
		if k.AlsoSigning {
			return finish(ReplacePartial, "The new key works. The old key is also a commit signing key on this account, so rossh kept it. Remove it on "+
				req.Account.Provider.Label()+" when you no longer need it for signing.")
		}
	}
	if err := record(ReplaceRemoving, ""); err != nil {
		return rec.Clone(), err
	}
	var failed []string
	for _, k := range olds {
		if err := p.DeleteKey(ctx, k.ID); err != nil && !IsStatus(err, http.StatusNotFound) {
			failed = append(failed, err.Error())
			continue
		}
		rec.RemovedKeyIDs = append(rec.RemovedKeyIDs, k.ID)
	}
	if len(failed) > 0 {
		return finish(ReplacePartial, "The new key works, but the old key could not be removed: "+strings.Join(failed, "; ")+". Retry, or remove it yourself.")
	}
	return finish(ReplaceDone, "")
}

// Verify proves that ep accepts signer, with the retries Replace uses: it
// runs v, retrying after each of delays (nil means DefaultVerifyDelays, an
// empty non-nil slice a single attempt) unless the error is permanent or
// ctx ends. A rotation verifies a new key on an account with it.
func Verify(ctx context.Context, v Verifier, ep Endpoint, signer ssh.Signer, delays []time.Duration) error {
	if v == nil || signer == nil {
		return errors.New("gitprov: Verify needs a verifier and a key")
	}
	return verify(ctx, v, ep, signer, delays)
}

// verify runs v, retrying after each of delays unless the error is
// permanent or ctx ends.
func verify(ctx context.Context, v Verifier, ep Endpoint, signer ssh.Signer, delays []time.Duration) error {
	if delays == nil {
		delays = DefaultVerifyDelays
	}
	for i := 0; ; i++ {
		err := v.VerifyKey(ctx, ep, signer)
		if err == nil {
			return nil
		}
		if IsPermanent(err) || ctx.Err() != nil || i >= len(delays) {
			return err
		}
		t := time.NewTimer(delays[i])
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return err
		}
	}
}
