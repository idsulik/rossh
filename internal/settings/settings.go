// Package settings stores the user's rossh preferences as JSON in the data
// directory (<DataDir>/settings.json).
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultReminderDays is the key age after which rossh suggests a
	// rotation.
	DefaultReminderDays = 365
	// MaxReminderDays bounds the reminder threshold (ten years).
	MaxReminderDays = 3650
	// MaxTemplateLength bounds the custom terminal command template.
	MaxTemplateLength = 1000

	// TerminalAuto picks the system terminal automatically.
	TerminalAuto = "auto"
	// TerminalCustom runs TerminalTemplate.
	TerminalCustom = "custom"
	// TemplatePlaceholder is replaced by the ssh command in
	// TerminalTemplate.
	TemplatePlaceholder = "{ssh}"
)

// Settings are the user's preferences.
type Settings struct {
	// ReminderDays is the key age, in days, after which rossh reminds the
	// user to rotate the key and reports it in the key health checks.
	ReminderDays int `json:"reminderDays"`
	// Terminal is TerminalAuto, TerminalCustom or the ID of a named
	// terminal (see package terminal).
	Terminal string `json:"terminal"`
	// TerminalTemplate is the command run for TerminalCustom, such as
	// "wezterm start -- {ssh}". It is kept when another terminal is
	// chosen.
	TerminalTemplate string `json:"terminalTemplate"`
}

// Defaults returns the settings used before the user changes anything.
func Defaults() Settings {
	return Settings{ReminderDays: DefaultReminderDays, Terminal: TerminalAuto}
}

// ReminderThreshold is ReminderDays as a duration.
func (s Settings) ReminderThreshold() time.Duration {
	return time.Duration(s.ReminderDays) * 24 * time.Hour
}

var terminalID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// Normalize fills unset fields with their defaults, trims the template and
// checks every field. Whether a named terminal exists is checked by the
// caller, which knows the terminals.
func Normalize(s Settings) (Settings, error) {
	if s.ReminderDays == 0 {
		s.ReminderDays = DefaultReminderDays
	}
	if s.ReminderDays < 1 || s.ReminderDays > MaxReminderDays {
		return s, fmt.Errorf("the reminder must be between 1 and %d days", MaxReminderDays)
	}
	s.Terminal = strings.TrimSpace(s.Terminal)
	if s.Terminal == "" {
		s.Terminal = TerminalAuto
	}
	if !terminalID.MatchString(s.Terminal) {
		return s, fmt.Errorf("unknown terminal %q", s.Terminal)
	}
	s.TerminalTemplate = strings.TrimSpace(s.TerminalTemplate)
	if utf8.RuneCountInString(s.TerminalTemplate) > MaxTemplateLength {
		return s, fmt.Errorf("the terminal command is longer than %d characters", MaxTemplateLength)
	}
	if strings.ContainsAny(s.TerminalTemplate, "\r\n\x00") {
		return s, errors.New("the terminal command must be a single line")
	}
	if s.Terminal == TerminalCustom {
		if s.TerminalTemplate == "" {
			return s, errors.New("enter the command that opens your terminal")
		}
		if !strings.Contains(s.TerminalTemplate, TemplatePlaceholder) {
			return s, fmt.Errorf("the terminal command must contain %s where the ssh command goes", TemplatePlaceholder)
		}
	}
	return s, nil
}

// Store keeps Settings in a JSON file at Path. A missing file holds the
// defaults.
type Store struct {
	Path string
}

// file is the on-disk format.
type file struct {
	Version int `json:"version"`
	Settings
}

const fileVersion = 1

var mu sync.Mutex

// Load returns the stored settings, with defaults for anything unset. A
// file with invalid values yields the defaults for those values, so a bad
// edit by hand never keeps rossh from starting.
func (st *Store) Load() (Settings, error) {
	mu.Lock()
	defer mu.Unlock()
	data, err := os.ReadFile(st.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return Defaults(), nil
	}
	if err != nil {
		return Defaults(), fmt.Errorf("read settings: %w", err)
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return Defaults(), fmt.Errorf("read settings %s: %w", st.Path, err)
	}
	s := f.Settings
	if n, err := Normalize(s); err == nil {
		return n, nil
	}
	// Keep the valid fields one by one.
	def := Defaults()
	if n, err := Normalize(Settings{ReminderDays: s.ReminderDays}); err == nil {
		def.ReminderDays = n.ReminderDays
	}
	if n, err := Normalize(Settings{Terminal: s.Terminal, TerminalTemplate: s.TerminalTemplate}); err == nil {
		def.Terminal, def.TerminalTemplate = n.Terminal, n.TerminalTemplate
	}
	return def, nil
}

// Save checks s, writes it atomically and returns it as stored.
func (st *Store) Save(s Settings) (Settings, error) {
	s, err := Normalize(s)
	if err != nil {
		return s, err
	}
	data, err := json.MarshalIndent(file{Version: fileVersion, Settings: s}, "", "  ")
	if err != nil {
		return s, err
	}
	mu.Lock()
	defer mu.Unlock()
	if err := writeAtomic(st.Path, append(data, '\n')); err != nil {
		return s, fmt.Errorf("write settings: %w", err)
	}
	return s, nil
}

// writeAtomic writes data to a temporary file next to path, syncs it and
// renames it over path, creating the directory if needed.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}
