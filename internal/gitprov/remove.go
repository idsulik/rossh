package gitprov

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// RemovalOutcome is how the removal of one key from an account ended.
type RemovalOutcome string

const (
	// RemovalRemoved: the provider deleted the key.
	RemovalRemoved RemovalOutcome = "removed"
	// RemovalAlreadyGone: the key was no longer on the account (it was
	// missing when the keys were listed again, or the provider answered
	// 404 to the delete). Nothing is left to do.
	RemovalAlreadyGone RemovalOutcome = "already_gone"
	// RemovalRefused: a guard stopped the removal; nothing was deleted.
	RemovalRefused RemovalOutcome = "refused"
	// RemovalFailed: the keys could not be listed again or the provider
	// refused the delete; the key may still be on the account.
	RemovalFailed RemovalOutcome = "failed"
)

// RemoveRequest asks to remove one key from the account of a Provider.
type RemoveRequest struct {
	// KeyID is the provider's ID of the key, as listed.
	KeyID string
	// Fingerprint is the SHA256 fingerprint the key had when it was
	// listed. The key is deleted only if the account still holds a key
	// with this ID and this fingerprint.
	Fingerprint string
	// Live reports whether fingerprint is a key the user has on this
	// machine right now (a private key in ~/.ssh), and its path. Such a
	// key is never removed: the user may still use it. An error refuses
	// the removal. Required.
	Live func(fingerprint string) (path string, live bool, err error)

	// ReplacedKey and OwnNewKey are the only exceptions to the Live guard,
	// and only the rotation engine sets them. Each one names a single
	// fingerprint and has an effect only when it equals Fingerprint; every
	// other key is still refused when it is local.
	//
	// ReplacedKey is the old key of a rotation, when the rotation removes
	// it from the account after the new key was verified there: the
	// rotation is replacing that local key.
	//
	// OwnNewKey is the new key of a rotation, when the rotation removes it
	// again: its verification failed, or the account is rolled back or
	// the whole rotation reverted. Until the rotation is finished, that
	// key is the staged ~/.ssh/<key>.rossh-new; after it, the live key.
	ReplacedKey string
	OwnNewKey   string
}

// exempt reports whether the Live guard lets fp through: fp is the one key
// the rotation that asks may remove (see ReplacedKey and OwnNewKey).
func (r RemoveRequest) exempt(fp string) bool {
	return fp != "" && (fp == strings.TrimSpace(r.ReplacedKey) || fp == strings.TrimSpace(r.OwnNewKey))
}

// Removal describes the removal of one key from an account. It holds IDs,
// titles and fingerprints only, never a token.
type Removal struct {
	KeyID       string         `json:"keyId"`
	Title       string         `json:"title"`
	Fingerprint string         `json:"fingerprint"`
	Outcome     RemovalOutcome `json:"outcome"`
	// Error explains a Refused or Failed outcome.
	Error string `json:"error,omitempty"`
}

// RefusedError is returned when a guard stops a removal.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return e.Reason }

// IsRefused reports whether err is a guard's refusal.
func IsRefused(err error) bool {
	var r *RefusedError
	return errors.As(err, &r)
}

// RemoveKey deletes one SSH authentication key from the account behind p,
// behind these guards, all checked before anything is deleted:
//
//   - the key is not one of the user's local keys (req.Live), unless it is
//     the one key a rotation removes on its own behalf (req.ReplacedKey or
//     req.OwnNewKey);
//   - the account still holds a key with req.KeyID, listed again now, and
//     its fingerprint is still req.Fingerprint, so a stale or reused ID
//     never deletes another key;
//   - the key is not a signing key (GitLab "signing" or
//     "auth_and_signing"; GitHub signing keys are never listed).
//
// A key that is already gone (missing from the new listing, or a 404 on
// delete) counts as removed: the outcome is RemovalAlreadyGone and the
// error nil. After a 404 the keys are listed once more, and a key that is
// still there makes the removal fail (GitHub answers 404 to a token that
// lacks the permission). The returned Removal is filled in for every outcome; the
// error is non-nil for RemovalRefused (a *RefusedError) and RemovalFailed.
func RemoveKey(ctx context.Context, p Provider, req RemoveRequest) (Removal, error) {
	rem := Removal{KeyID: strings.TrimSpace(req.KeyID), Fingerprint: strings.TrimSpace(req.Fingerprint)}
	refuse := func(format string, args ...any) (Removal, error) {
		err := &RefusedError{Reason: fmt.Sprintf(format, args...)}
		rem.Outcome, rem.Error = RemovalRefused, err.Reason
		return rem, err
	}
	fail := func(err error) (Removal, error) {
		rem.Outcome, rem.Error = RemovalFailed, err.Error()
		return rem, err
	}
	if rem.KeyID == "" || rem.Fingerprint == "" {
		return refuse("the key to remove needs its ID and fingerprint")
	}
	if req.Live == nil {
		return refuse("rossh cannot compare the key with your local keys")
	}
	if !req.exempt(rem.Fingerprint) {
		if path, live, err := req.Live(rem.Fingerprint); err != nil {
			return refuse("rossh could not compare the key with your local keys, so it was not removed: %v", err)
		} else if live {
			return refuse("this is your local key %s; rossh does not remove a key you still have on this machine, since you may be using it", path)
		}
	}

	keys, err := p.ListKeys(ctx)
	if err != nil {
		return fail(fmt.Errorf("list the account's keys again: %w", err))
	}
	var found *Key
	for i := range keys {
		if keys[i].ID == rem.KeyID {
			found = &keys[i]
			break
		}
	}
	if found == nil {
		rem.Outcome = RemovalAlreadyGone
		return rem, nil
	}
	rem.Title = found.Title
	if found.Fingerprint == "" || found.Fingerprint != rem.Fingerprint {
		return refuse("the key with this ID is no longer the key that was listed (it is now %s); list the keys again", orUnknown(found.Fingerprint))
	}
	if found.Signing() {
		return refuse("this key is also used to sign commits; rossh only manages authentication keys, so remove it in the provider's settings if you want to")
	}

	if err := p.DeleteKey(ctx, found.ID); err != nil {
		if IsStatus(err, http.StatusNotFound) {
			// Gone already, unless the provider still lists it: GitHub
			// also answers 404 when the token may not delete keys.
			if again, lerr := p.ListKeys(ctx); lerr == nil {
				for _, k := range again {
					if k.ID == found.ID {
						return fail(fmt.Errorf("%w; the key is still on the account", err))
					}
				}
			}
			rem.Outcome = RemovalAlreadyGone
			return rem, nil
		}
		return fail(err)
	}
	rem.Outcome = RemovalRemoved
	return rem, nil
}

func orUnknown(fp string) string {
	if fp == "" {
		return "a key rossh cannot read"
	}
	return fp
}
