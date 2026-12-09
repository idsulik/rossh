package cloud

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/accounts"
)

// ReplaceState is where the replacement of a key on one cloud account
// stands.
type ReplaceState string

const (
	// ReplaceAdding: the new key is being imported. Seen only while
	// running or after an interruption; the old key is still there.
	ReplaceAdding ReplaceState = "adding"
	// ReplaceRemoving: the new key is in the key list and the old key is
	// being deleted.
	ReplaceRemoving ReplaceState = "removing"
	// ReplaceDone: the new key replaced the old one everywhere it was.
	ReplaceDone ReplaceState = "done"
	// ReplacePartial: the new key was imported but an old key was kept,
	// or some regions could not be checked (Error says which). Running
	// Replace again is safe.
	ReplacePartial ReplaceState = "partial"
	// ReplaceFailed: the keys could not be listed or the new key could not
	// be imported anywhere, so the old key was kept; or (AWS) the old key
	// pair was deleted in some region but the new one could not be
	// imported there (a KeyChange with Removed and no NewKeyID). Running
	// Replace again with the record as Previous imports what is missing.
	ReplaceFailed ReplaceState = "failed"
	// ReplaceNotFound: the old key is not in the account's key list;
	// nothing was changed.
	ReplaceNotFound ReplaceState = "not_found"
)

// KeyChange records the replacement of one old key entry (for AWS, one key
// pair in one region).
//
// On AWS the new key pair takes the old one's exact name, so it is
// replaced in place: the old pair is deleted first (AWS key names are
// unique per region), then the new key is imported under that name.
// Removed with an empty NewKeyID means the region has neither key until a
// retry imports the new one.
type KeyChange struct {
	// Region is the AWS region; "" for other providers.
	Region   string `json:"region,omitempty"`
	OldKeyID string `json:"oldKeyId"`
	OldName  string `json:"oldName"`
	// NewKeyID and NewName describe the new key's entry once imported.
	NewKeyID string `json:"newKeyId,omitempty"`
	NewName  string `json:"newName,omitempty"`
	// Removed is set once the old entry was deleted.
	Removed bool   `json:"removed"`
	Error   string `json:"error,omitempty"`
}

// Replacement records the replacement of a rotated key in one cloud
// account's key list. It is stored in the rotation job and holds IDs, names
// and fingerprints only, never a credential.
type Replacement struct {
	AccountID      string            `json:"accountId"`
	Provider       accounts.Provider `json:"provider"`
	AccountName    string            `json:"accountName"`
	State          ReplaceState      `json:"state"`
	OldFingerprint string            `json:"oldFingerprint"`
	NewFingerprint string            `json:"newFingerprint"`
	Changes        []KeyChange       `json:"changes,omitempty"`
	// UncheckedRegions are AWS regions whose key pairs could not be
	// listed, so they may still hold the old key.
	UncheckedRegions []string `json:"uncheckedRegions,omitempty"`
	// Error explains a Partial, Failed or NotFound state.
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Clone returns a deep copy of r.
func (r Replacement) Clone() Replacement {
	r.Changes = slices.Clone(r.Changes)
	r.UncheckedRegions = slices.Clone(r.UncheckedRegions)
	return r
}

// ReplaceRequest asks to replace a rotated key in one cloud account.
type ReplaceRequest struct {
	Account accounts.Account
	// OldFingerprint is the SHA256 fingerprint of the key being replaced.
	OldFingerprint string
	// NewPublicKey is the new key in authorized_keys form.
	NewPublicKey string
	// Now is the time used for the new key's name and the record.
	Now func() time.Time
	// Record, if set, is called with the record before each change and
	// with the outcome. If it fails, Replace stops right there and returns
	// the error.
	Record func(Replacement) error
	// Previous is the record of an earlier run on this account, if any. An
	// AWS region whose old key pair that run deleted without importing the
	// new one gets the new key imported, even though the old key is gone.
	Previous *Replacement
}

var nameSuffix = regexp.MustCompile(`\s*\(?rossh \d{4}-\d{2}-\d{2}\)?$`)

// maxNameBase bounds the part of a name taken from the old key, so the new
// name stays within every provider's limit (AWS: 255 characters).
const maxNameBase = 200

// NewName returns the name for the new key: the old key's name without a
// previous " rossh YYYY-MM-DD" suffix, followed by " rossh <date>" (UTC).
func NewName(oldName string, now time.Time) string {
	base := strings.TrimSpace(nameSuffix.ReplaceAllString(strings.TrimSpace(oldName), ""))
	if r := []rune(base); len(r) > maxNameBase {
		base = strings.TrimSpace(string(r[:maxNameBase]))
	}
	tag := "rossh " + now.UTC().Format("2006-01-02")
	if base == "" {
		return tag
	}
	return base + " " + tag
}

// Replace replaces the old key with the new one in the key list of the
// account behind p, for VMs created later. No running VM is touched, and
// nothing can be verified: the key list is only used when a VM is created.
//
// On AWS, in each scanned region that holds the old key pair, the old pair
// is deleted and the new key imported under the same name, so launch
// templates, Auto Scaling groups and Terraform that name the key keep
// working. A key list only affects VMs created later, so this order cannot
// lock anyone out of a running machine. If the import fails after the
// delete, the region is recorded as failed and a retry (with Previous)
// only imports.
//
// On Hetzner and DigitalOcean the new key is added first and the old one
// deleted only once the new one is in place. DigitalOcean allows two keys
// with the same name, so the new key takes the old name (falling back to
// "<name> rossh <date>" if refused); Hetzner requires unique names, so the
// new key is named "<name> rossh <date>".
//
// The outcome is returned in the Replacement; the error is non-nil only
// when the request is invalid or Record failed.
func Replace(ctx context.Context, p Provider, req ReplaceRequest) (Replacement, error) {
	newLine, newFP := parsePublicKey(req.NewPublicKey)
	switch {
	case newFP == "":
		return Replacement{}, errors.New("the new public key is not valid")
	case req.OldFingerprint == "" || req.OldFingerprint == newFP:
		return Replacement{}, errors.New("the old key must be a different key")
	case p == nil:
		return Replacement{}, errors.New("cloud: Replace needs a provider")
	}
	now := req.Now
	if now == nil {
		now = time.Now
	}
	r := &replacer{
		p: p, req: req, now: now, newLine: newLine,
		rec: Replacement{
			AccountID:      req.Account.ID,
			Provider:       req.Account.Provider,
			AccountName:    req.Account.Label(),
			OldFingerprint: req.OldFingerprint,
			NewFingerprint: newFP,
		},
	}

	keys, err := p.ListKeys(ctx)
	var re *RegionError
	switch {
	case errors.As(err, &re):
		r.rec.UncheckedRegions = re.Regions()
		r.unchecked = fmt.Sprintf(" The key pairs of %s could not be listed, so the old key may still be there: %s. Retry later.",
			strings.Join(r.rec.UncheckedRegions, ", "), re.Error())
	case err != nil:
		return r.finish(ReplaceFailed, "Could not list the account's SSH keys: "+err.Error())
	}
	if req.Account.Provider == accounts.AWS {
		return r.sameName(ctx, keys)
	}
	return r.addThenDelete(ctx, keys)
}

// replacer carries one Replace run.
type replacer struct {
	p         Provider
	req       ReplaceRequest
	now       func() time.Time
	newLine   string
	rec       Replacement
	unchecked string
}

func (r *replacer) record(state ReplaceState, msg string) error {
	r.rec.State, r.rec.Error = state, msg
	r.rec.UpdatedAt = r.now().UTC()
	if r.req.Record == nil {
		return nil
	}
	return r.req.Record(r.rec.Clone())
}

// finish records a final state; its error is Replace's error.
func (r *replacer) finish(state ReplaceState, msg string) (Replacement, error) {
	err := r.record(state, msg)
	return r.rec.Clone(), err
}

// nothingToDo ends a run that found no old key to replace.
func (r *replacer) nothingToDo(hasNew bool) (Replacement, error) {
	switch {
	case r.unchecked != "":
		return r.finish(ReplacePartial, "The old key was not found in the regions that could be checked."+r.unchecked)
	case hasNew:
		// Replaced before (for example, the outcome was not saved).
		return r.finish(ReplaceDone, "")
	}
	return r.finish(ReplaceNotFound, "The old key is not in this account's key list.")
}

// sameName replaces AWS key pairs in place: delete the old pair, then
// import the new key under the same name, region by region.
func (r *replacer) sameName(ctx context.Context, keys []Key) (Replacement, error) {
	newFP := r.rec.NewFingerprint
	type entry struct {
		change KeyChange
		old    Key
	}
	var work []entry
	seen := map[string]bool{}
	hasNew := false
	for _, k := range keys {
		switch k.Fingerprint {
		case r.req.OldFingerprint:
			if id := k.Region + "\x00" + k.Name; !seen[id] {
				seen[id] = true
				work = append(work, entry{change: KeyChange{Region: k.Region, OldKeyID: k.ID, OldName: k.Name, NewName: k.Name}, old: k})
			}
		case newFP:
			hasNew = true
		}
	}
	// Regions where an earlier run deleted the old pair but could not
	// import the new one: import only (unless the old pair is back, handled above).
	// An earlier run that stopped right after a delete, before it could
	// record it, left a change that is not marked Removed although the
	// old pair is gone: in a region that was listed, a missing old pair
	// counts as removed, so the new key is imported there too.
	if prev := r.req.Previous; prev != nil {
		for _, c := range prev.Changes {
			if c.NewKeyID != "" || c.OldName == "" {
				continue
			}
			k := c.Region + "\x00" + c.OldName
			if seen[k] {
				continue
			}
			if !c.Removed && slices.Contains(r.rec.UncheckedRegions, c.Region) {
				continue // not listed: the old pair may still be there
			}
			seen[k] = true
			work = append(work, entry{change: KeyChange{Region: c.Region, OldKeyID: c.OldKeyID, OldName: c.OldName, NewName: c.OldName, Removed: true}})
		}
	}
	// Regions an earlier run finished stay in the record.
	var carried []KeyChange
	if prev := r.req.Previous; prev != nil {
		for _, c := range prev.Changes {
			if c.NewKeyID != "" && !seen[c.Region+"\x00"+c.OldName] {
				carried = append(carried, c)
			}
		}
	}
	r.rec.Changes = slices.Clone(carried)
	if len(work) == 0 {
		return r.nothingToDo(hasNew || len(carried) > 0)
	}
	snapshot := func() {
		r.rec.Changes = append(r.rec.Changes[:0], carried...)
		for _, w := range work {
			r.rec.Changes = append(r.rec.Changes, w.change)
		}
	}
	// named returns the listed key with this name in the region.
	named := func(region, name string) *Key {
		for i, k := range keys {
			if k.Region == region && k.Name == name {
				return &keys[i]
			}
		}
		return nil
	}

	for i := range work {
		c := &work[i].change
		c.Error = ""
		if !c.Removed {
			snapshot()
			if err := r.record(ReplaceRemoving, ""); err != nil {
				return r.rec.Clone(), err
			}
			if err := r.p.DeleteKey(ctx, work[i].old); err != nil && !IsNotFound(err) {
				c.Error = "Could not remove the old key pair, so nothing changed in this region: " + err.Error()
				continue
			}
			c.Removed = true
			snapshot()
			// Remember at once that this region has no key now.
			if err := r.record(ReplaceAdding, ""); err != nil {
				return r.rec.Clone(), err
			}
		} else if k := named(c.Region, c.NewName); k != nil {
			// A retry: the name is taken again.
			if k.Fingerprint == newFP {
				c.NewKeyID = k.ID
				continue
			}
			c.Error = fmt.Sprintf("The old key pair was removed earlier, and a different key pair named %q now exists in this region, so rossh did not upload the new key. Check it in the AWS console.", c.NewName)
			continue
		}
		k, err := r.p.ImportKey(ctx, c.Region, c.NewName, r.newLine)
		if err != nil {
			c.Error = "Old key removed, new key not uploaded — retry. " + err.Error()
			continue
		}
		c.NewKeyID = k.ID
	}
	snapshot()

	var failed, kept []string
	for _, w := range work {
		c := w.change
		switch {
		case c.Error == "":
		case c.Removed && c.NewKeyID == "":
			failed = append(failed, c.Region+": "+c.Error)
		default:
			kept = append(kept, c.Region+": "+c.Error)
		}
	}
	msg := strings.TrimSpace(strings.Join(append(failed, kept...), " ") + r.unchecked)
	switch {
	case len(failed) > 0:
		return r.finish(ReplaceFailed, msg)
	case len(kept) == len(work) && len(carried) == 0:
		return r.finish(ReplaceFailed, msg)
	case len(kept) > 0 || r.unchecked != "":
		return r.finish(ReplacePartial, msg)
	}
	return r.finish(ReplaceDone, "")
}

// addThenDelete replaces a Hetzner or DigitalOcean key: import the new key,
// then delete the old one once the new one is in place.
func (r *replacer) addThenDelete(ctx context.Context, keys []Key) (Replacement, error) {
	newFP := r.rec.NewFingerprint
	type pending struct {
		change KeyChange
		old    Key
	}
	var work []pending
	var existing *Key
	for i, k := range keys {
		switch k.Fingerprint {
		case r.req.OldFingerprint:
			work = append(work, pending{change: KeyChange{OldKeyID: k.ID, OldName: k.Name, NewName: r.newName(k.Name)}, old: k})
		case newFP:
			if existing == nil {
				existing = &keys[i]
			}
		}
	}
	if len(work) == 0 {
		return r.nothingToDo(existing != nil)
	}
	snapshot := func() {
		r.rec.Changes = r.rec.Changes[:0]
		for _, w := range work {
			r.rec.Changes = append(r.rec.Changes, w.change)
		}
	}
	// These providers hold a public key only once per account: a key that
	// is already there (a retry) is used as it is.
	if existing != nil {
		for i := range work {
			work[i].change.NewKeyID, work[i].change.NewName = existing.ID, existing.Name
		}
	}
	snapshot()
	if err := r.record(ReplaceAdding, ""); err != nil {
		return r.rec.Clone(), err
	}
	if existing == nil {
		c := &work[0].change
		k, err := r.p.ImportKey(ctx, "", c.NewName, r.newLine)
		var ae *APIError
		if err != nil && c.NewName == c.OldName && errors.As(err, &ae) && (ae.Status == http.StatusUnprocessableEntity || ae.Status == http.StatusConflict) {
			// The name may be taken after all: use a dated name.
			c.NewName = NewName(c.OldName, r.now())
			k, err = r.p.ImportKey(ctx, "", c.NewName, r.newLine)
		}
		if err != nil {
			c.Error = "Could not add the new key: " + err.Error()
			snapshot()
			return r.finish(ReplaceFailed, c.Error+". The old key was kept.")
		}
		if k.Name != "" {
			c.NewName = k.Name
		}
		for i := range work {
			work[i].change.NewKeyID, work[i].change.NewName = k.ID, c.NewName
		}
	}
	snapshot()
	if err := r.record(ReplaceRemoving, ""); err != nil {
		return r.rec.Clone(), err
	}
	// Nothing is deleted unless the new key is in place next to it, so new
	// VMs always get a key the user holds.
	var problems []string
	for i := range work {
		c := &work[i].change
		if err := r.p.DeleteKey(ctx, work[i].old); err != nil && !IsNotFound(err) {
			c.Error = "The new key was added, but the old key could not be removed: " + err.Error()
			problems = append(problems, c.Error)
			continue
		}
		c.Removed = true
	}
	snapshot()
	if len(problems) > 0 {
		return r.finish(ReplacePartial, strings.Join(problems, " ")+" Retry, or remove it yourself in the provider's console.")
	}
	return r.finish(ReplaceDone, "")
}

// newName is the name of the new key on Hetzner or DigitalOcean.
func (r *replacer) newName(old string) string {
	if r.req.Account.Provider == accounts.DigitalOcean && strings.TrimSpace(old) != "" {
		return old
	}
	return NewName(old, r.now())
}
