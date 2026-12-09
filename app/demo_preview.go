package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/idsulik/rossh/internal/appdata"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
	"github.com/idsulik/rossh/internal/sshconfig"
)

// previewRotation is the demo's dry run. The per-host lines come from the
// engine's own PreviewHostLines over the demo probe results; the accounts
// from the engine's PlanAccounts over the demo accounts; the local part
// mirrors what the demo's finalizeJob would do.
func (d *demoBackend) previewRotation(ctx context.Context, req rotation.StartRequest, m probe.Matrix) (rotation.Preview, error) {
	if len(req.HostIDs) == 0 && len(req.AccountIDs) == 0 {
		return rotation.Preview{}, errors.New("no hosts or accounts selected")
	}
	p, err := d.previewRotationLocal(ctx, req, m)
	if err != nil {
		return rotation.Preview{}, err
	}
	listings, err := rotation.ListAccountsOf(ctx, demoAccounts{d})
	if err != nil {
		return rotation.Preview{}, err
	}
	p.AddAccounts(rotation.PlanAccounts(listings, p.OldFingerprint, req.AccountIDs, time.Now()), req.AccountIDs)
	return p, nil
}

// previewRotationLocal is previewRotation without the accounts.
func (d *demoBackend) previewRotationLocal(ctx context.Context, req rotation.StartRequest, m probe.Matrix) (rotation.Preview, error) {
	newType := req.NewType
	if newType == "" {
		newType = keys.KeyEd25519
	}
	switch newType {
	case keys.KeyEd25519, keys.KeyRSA, keys.KeyECDSA:
	default:
		return rotation.Preview{}, fmt.Errorf("unsupported key type %q", newType)
	}
	if err := ctx.Err(); err != nil {
		return rotation.Preview{}, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	ki := d.keyIndexLocked(req.KeyPath)
	if ki < 0 {
		return rotation.Preview{}, fmt.Errorf("%s is not among the scanned keys; rescan and try again", req.KeyPath)
	}
	old := d.keys[ki]
	if old.Hardware || old.Type == keys.KeyUnsupported {
		return rotation.Preview{}, errors.New("keys of this type cannot be rotated")
	}
	oldPath := old.PrivatePath
	staged := oldPath + rotation.StagedSuffix
	now := time.Now()

	p := rotation.Preview{
		KeyPath:        oldPath,
		OldFingerprint: old.Fingerprint,
		OldType:        old.Type,
		NewType:        newType,
		Hosts:          []rotation.PreviewHost{},
		Warnings:       []string{},
	}
	if err := d.unfinishedJobLocked(oldPath, staged); err != nil {
		p.Warnings = append(p.Warnings, err.Error())
	}

	results := map[string]probe.HostResult{}
	for _, r := range m.Hosts {
		results[r.HostID] = r
	}
	seen := map[string]string{}
	var changed []*demoHost
	for _, id := range req.HostIDs {
		dh := d.hostByID(id)
		if dh == nil {
			return rotation.Preview{}, fmt.Errorf("unknown host %q", id)
		}
		endpoint := inventory.Endpoint(dh.host.Config)
		if other, dup := seen[endpoint]; dup {
			return rotation.Preview{}, fmt.Errorf("%w: %s and %s (%s)", rotation.ErrDuplicateEndpoint, other, dh.host.Alias, endpoint)
		}
		seen[endpoint] = dh.host.Alias
		var rp *probe.HostResult
		if r, ok := results[id]; ok {
			rp = &r
		}
		ph := rotation.PreviewHostLines(id, dh.host.Alias, rp, old.Fingerprint, newType, req.Bits, now)
		p.Hosts = append(p.Hosts, ph)
		if ph.Outcome == rotation.PreviewChange {
			changed = append(changed, dh)
		}
	}

	// The local side, as finalizeJob would do it.
	live, renamed := oldPath, false
	base := filepath.Base(oldPath)
	if newType != old.Type && (base == "id_rsa" || base == "id_ecdsa" || base == "id_dsa") {
		live = filepath.Join(filepath.Dir(oldPath), "id_"+string(newType))
		if d.keyIndexLocked(live) >= 0 {
			live = filepath.Join(filepath.Dir(oldPath), "id_"+string(newType)+"_rossh_"+now.UTC().Format("20060102"))
			renamed = true
		}
	}
	l := rotation.PreviewLocal{
		StagedPath:   staged,
		LivePath:     live,
		Moves:        live != oldPath,
		ArchiveDir:   filepath.Join(d.sshDir, "rossh-archive", appdata.Timestamp(now)),
		ConfigStatus: rotation.PreviewConfigUnchanged,
		ConfigEdits:  []sshconfig.Edit{},
		ManualHosts:  []string{},
	}
	if l.Moves {
		displayLive := "~/.ssh/" + filepath.Base(live)
		cfgPath := filepath.Join(d.sshDir, "config")
		for _, dh := range changed {
			if dh.manual != nil || !renamed {
				continue // OpenSSH finds the default name on its own
			}
			if dh.explicitID {
				l.ConfigEdits = append(l.ConfigEdits,
					sshconfig.Edit{File: cfgPath, Line: dh.configLine + 3, Kind: sshconfig.EditInsertAfter, Text: "    IdentityFile " + displayLive},
					sshconfig.Edit{File: cfgPath, Line: dh.configLine + 3, Kind: sshconfig.EditDelete, Text: "    IdentityFile ~/.ssh/" + base},
				)
			} else {
				l.ConfigEdits = append(l.ConfigEdits,
					sshconfig.Edit{File: cfgPath, Line: dh.configLine, Kind: sshconfig.EditInsertAfter, Text: "    IdentityFile " + displayLive})
			}
		}
		if len(l.ConfigEdits) > 0 {
			l.ConfigStatus = rotation.PreviewConfigEdits
		}
		for _, dh := range d.hosts {
			if dh.manual != nil && dh.manual.IdentityFile != "" && filepath.Clean(d.expandHome(dh.manual.IdentityFile)) == oldPath {
				l.ManualHosts = append(l.ManualHosts, dh.host.Alias)
			}
		}
	}
	p.Local = l
	return p, nil
}
