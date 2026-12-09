package app

import (
	"time"

	"github.com/idsulik/rossh/internal/health"
	"github.com/idsulik/rossh/internal/settings"
)

// HealthReport lists the key health findings for the local keys.
type HealthReport struct {
	// Findings are the problems found, most severe first.
	Findings []health.Finding `json:"findings"`
	// CanFixPermissions reports whether FixPermissions is available on
	// this system (macOS and Linux, not Windows).
	CanFixPermissions bool `json:"canFixPermissions"`
	// ReminderDays is the age threshold the age check used.
	ReminderDays int `json:"reminderDays"`
}

// GetSettings returns the user's settings, with defaults for anything not
// set yet.
func (a *App) GetSettings() (settings.Settings, error) {
	b, _, err := a.backend()
	if err != nil {
		return settings.Defaults(), err
	}
	return b.getSettings()
}

// SaveSettings checks and stores the user's settings and returns them as
// stored.
func (a *App) SaveSettings(s settings.Settings) (settings.Settings, error) {
	b, _, err := a.backend()
	if err != nil {
		return s, err
	}
	s, err = settings.Normalize(s)
	if err != nil {
		return s, err
	}
	if err := checkTerminal(s); err != nil {
		return s, err
	}
	return b.saveSettings(s)
}

// KeyHealth checks the local keys: weak or outdated key types, missing
// passphrases, keys older than the reminder threshold and, on macOS and
// Linux, file permissions. Nothing is changed.
func (a *App) KeyHealth() (HealthReport, error) {
	b, _, err := a.backend()
	if err != nil {
		return HealthReport{Findings: []health.Finding{}}, err
	}
	s, err := b.getSettings()
	if err != nil {
		s = settings.Defaults()
	}
	fs, err := b.keyHealth(time.Now(), s.ReminderThreshold())
	return HealthReport{
		Findings:          nonNil(fs),
		CanFixPermissions: health.PermissionChecks(),
		ReminderDays:      s.ReminderDays,
	}, err
}

// FixPermissions sets ~/.ssh to 0700 and the private key files to 0600
// where other users can access them. Only the user's own files are changed,
// and only on macOS and Linux. It returns the paths it changed.
func (a *App) FixPermissions() ([]string, error) {
	b, _, err := a.backend()
	if err != nil {
		return []string{}, err
	}
	changed, err := b.fixPermissions()
	return nonNil(changed), err
}
