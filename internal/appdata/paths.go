// Package appdata locates the directories rossh uses and formats the
// timestamps that appear in backup and archive names.
package appdata

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// appName is the directory name used under the user configuration directory.
const appName = "rossh"

// timestampLayout is the UTC layout used in backup and archive names, such as
// authorized_keys.rossh-20261208T060503Z.
const timestampLayout = "20060102T150405Z"

// userConfigDir and userHomeDir are variables so tests can override them on
// every operating system.
var (
	userConfigDir = os.UserConfigDir
	userHomeDir   = os.UserHomeDir
)

// DataDir returns <UserConfigDir>/rossh and creates it with mode 0700 if it
// does not exist.
func DataDir() (string, error) {
	base, err := userConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	dir := filepath.Join(base, appName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create data directory: %w", err)
	}
	return dir, nil
}

// SSHDir returns the user's SSH directory: ~/.ssh, or %USERPROFILE%\.ssh on
// Windows. It does not create the directory.
func SSHDir() (string, error) {
	home, err := userHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, ".ssh"), nil
}

// Timestamp formats t in UTC as 20060102T150405Z.
func Timestamp(t time.Time) string {
	return t.UTC().Format(timestampLayout)
}
