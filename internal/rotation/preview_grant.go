package rotation

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/probe"
)

// Outcomes of a previewed grant on one host, besides PreviewChange,
// PreviewSkip, PreviewUnsupported and PreviewUnknown.
const (
	// PreviewAlreadyPresent: every key is already in authorized_keys with
	// the requested options; nothing would be written.
	PreviewAlreadyPresent PreviewOutcome = "already_present"
	// PreviewPresentDifferent: a key is already in authorized_keys with
	// other options; nothing would be written.
	PreviewPresentDifferent PreviewOutcome = "present_different"
)

// GrantPreviewHost is the predicted change of a grant on one host.
type GrantPreviewHost struct {
	HostID  string         `json:"hostId"`
	Alias   string         `json:"alias"`
	Outcome PreviewOutcome `json:"outcome"`
	// Reason explains any outcome but PreviewChange, or adds a note to it.
	Reason string `json:"reason"`
	// ServerVersion is the SSH version string from the last probe.
	ServerVersion string `json:"serverVersion"`
	// Lines are the key lines of authorized_keys in file order as they
	// would be after the grant: the existing ones kept, the new ones added
	// at the end. Comments and blank lines are not listed; they are never
	// changed.
	Lines []PreviewLine `json:"lines"`
	// Added counts the lines that would be added.
	Added int `json:"added"`
}

// GrantPreview is a dry run of a grant: the exact lines StartGrant would
// append on each host, computed without changing anything or connecting
// anywhere.
type GrantPreview struct {
	// Keys are the keys with the exact line each would get.
	Keys []GrantedKey `json:"keys"`
	// Options is the options text of every added line.
	Options string             `json:"options"`
	Expires string             `json:"expires"`
	From    string             `json:"from"`
	Hosts   []GrantPreviewHost `json:"hosts"`
	// Warnings are things to know before starting.
	Warnings []string `json:"warnings"`
	// ReadAt is when the probe whose reads the preview uses ended. The
	// caller sets it.
	ReadAt time.Time `json:"readAt"`
}

// PreviewGrant predicts what StartGrant would do with req, from m, the
// latest probe of the hosts. It writes nothing and opens no connection.
// StartGrant reads every file again, so the actual change follows the files
// (and server versions) as they are then.
func (e *Engine) PreviewGrant(req GrantRequest, m probe.Matrix) (GrantPreview, error) {
	if e.Hosts == nil {
		return GrantPreview{}, errors.New("rotation: Engine needs Hosts")
	}
	rec, err := NewGrantRecord(req, e.now())
	if err != nil {
		return GrantPreview{}, err
	}
	if len(req.HostIDs) == 0 {
		return GrantPreview{}, errors.New("no hosts selected")
	}
	selected, err := e.selectHosts(req.HostIDs)
	if err != nil {
		return GrantPreview{}, err
	}
	results := make(map[string]probe.HostResult, len(m.Hosts))
	for _, r := range m.Hosts {
		results[r.HostID] = r
	}
	p := GrantPreview{
		Keys:     rec.Keys,
		Options:  rec.Options,
		Expires:  rec.Expires,
		From:     rec.From,
		Hosts:    []GrantPreviewHost{},
		Warnings: []string{},
	}
	if rec.Expires != "" {
		p.Warnings = append(p.Warnings, fmt.Sprintf("The keys stop working at the start of %s in each server's time zone. Hosts that do not run OpenSSH 8.2 or later are skipped, so a temporary key is never added where it might not expire.", rec.Expires))
	}
	for _, h := range selected {
		r, ok := results[h.ID]
		var rp *probe.HostResult
		if ok {
			rp = &r
		}
		p.Hosts = append(p.Hosts, PreviewGrantHost(h.ID, h.Alias, rp, rec))
	}
	return p, nil
}

// PreviewGrantHost predicts a grant of rec on one host from its probe
// result r (nil if it has not been probed).
func PreviewGrantHost(hostID, alias string, r *probe.HostResult, rec *GrantRecord) GrantPreviewHost {
	ph := GrantPreviewHost{HostID: hostID, Alias: alias, Lines: []PreviewLine{}}
	switch {
	case r == nil:
		ph.Outcome, ph.Reason = PreviewUnknown, "not checked yet; the grant reads the file when it runs"
		return ph
	case r.Unsupported != "":
		ph.Outcome, ph.Reason = PreviewUnsupported, r.Unsupported
		return ph
	case !r.Reachable || r.Error != "":
		ph.Outcome, ph.Reason = PreviewUnknown, "the last check failed: "+r.Error
		return ph
	}
	ph.ServerVersion = r.ServerVersion

	var add []string
	var different []string
	present := 0
	for _, k := range rec.Keys {
		state := "absent"
		for _, e := range r.Keys {
			if e.Fingerprint != k.Fingerprint {
				continue
			}
			if e.Options == rec.Options {
				state = "same"
				break
			}
			state = "different"
		}
		switch state {
		case "absent":
			add = append(add, k.Line)
		case "same":
			present++
		default:
			different = append(different, k.Fingerprint)
		}
	}
	for _, e := range r.Keys {
		ph.Lines = append(ph.Lines, PreviewLine{Kind: PreviewKeep, Text: e.Line})
	}
	switch {
	case len(different) > 0:
		ph.Outcome = PreviewPresentDifferent
		ph.Reason = fmt.Sprintf("already in authorized_keys with other options (%s); nothing would be changed", strings.Join(different, ", "))
		return ph
	case len(add) == 0:
		ph.Outcome, ph.Reason = PreviewAlreadyPresent, "already in authorized_keys with these options; nothing would be changed"
		return ph
	case rec.Expires != "" && r.ServerVersion == "":
		ph.Outcome = PreviewChange
		ph.Reason = "the server's SSH version is not known yet; the grant checks it before adding a key that must expire"
	case rec.Expires != "" && !SupportsExpiryTime(r.ServerVersion):
		ph.Outcome = PreviewSkip
		ph.Reason = fmt.Sprintf("%s (the server reports %q; OpenSSH 8.2 or later is needed)", errNoExpirySupport, r.ServerVersion)
		return ph
	default:
		ph.Outcome = PreviewChange
	}
	if present > 0 {
		note := fmt.Sprintf("%d of the keys are already there and will not be added again", present)
		if present == 1 {
			note = "1 of the keys is already there and will not be added again"
		}
		if ph.Reason != "" {
			ph.Reason += "; " + note
		} else {
			ph.Reason = note
		}
	}
	for _, l := range add {
		ph.Lines = append(ph.Lines, PreviewLine{Kind: PreviewAdd, Text: l})
	}
	ph.Added = len(add)
	return ph
}
