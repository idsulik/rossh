package app

import (
	"context"
	"time"

	"github.com/idsulik/rossh/internal/health"
	"github.com/idsulik/rossh/internal/settings"
)

// Demo key health: the checks run on the demo keys' metadata only (no file
// is read), plus one simulated permission problem on id_ed25519 that "Fix
// permissions" clears. Settings are kept in memory.

func (d *demoBackend) getSettings() (settings.Settings, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.settings, nil
}

func (d *demoBackend) saveSettings(s settings.Settings) (settings.Settings, error) {
	s, err := settings.Normalize(s)
	if err != nil {
		return s, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.settings = s
	return s, nil
}

func (d *demoBackend) keyHealth(now time.Time, threshold time.Duration) ([]health.Finding, error) {
	d.mu.Lock()
	ks := append(d.keys[:0:0], d.keys...)
	fixed := d.permsFixed
	d.mu.Unlock()
	// An empty SSH directory turns off the file checks: demo mode never
	// reads the file system.
	out := health.Check(ks, "", now, threshold)
	if fixed || !health.PermissionChecks() {
		return out, nil
	}
	ed := d.keyPath("id_ed25519")
	for _, k := range ks {
		if k.PrivatePath == ed {
			perm := health.Finding{
				KeyPath:  ed,
				Check:    health.CheckKeyPermissions,
				Severity: health.SeverityHigh,
				Message:  "The private key file can be read by other users (mode 0644). OpenSSH refuses to use it until only you can read it.",
				Action:   health.ActionFixPermissions,
				Mode:     0o644,
			}
			out = append([]health.Finding{perm}, out...)
		}
	}
	return out, nil
}

func (d *demoBackend) fixPermissions() ([]string, error) {
	if !health.PermissionChecks() {
		return nil, health.ErrFixUnsupported
	}
	if err := pause(context.Background(), 300, 600); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.permsFixed {
		return nil, nil
	}
	d.permsFixed = true
	return []string{d.keyPath("id_ed25519")}, nil
}
