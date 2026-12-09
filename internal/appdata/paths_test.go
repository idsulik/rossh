package appdata

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestTimestampFormat(t *testing.T) {
	ts := time.Date(2026, 12, 8, 9, 5, 3, 0, time.FixedZone("X", 3*3600))
	if got := Timestamp(ts); got != "20261208T060503Z" {
		t.Fatalf("got %q", got)
	}
}

func TestDataDirCreated(t *testing.T) {
	base := t.TempDir()
	overrideUserConfigDir(t, base)

	d, err := DataDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(base, "rossh"); d != want {
		t.Fatalf("got %q, want %q", d, want)
	}
	st, err := os.Stat(d)
	if err != nil {
		t.Fatal(err)
	}
	if !st.IsDir() {
		t.Fatal("not a directory")
	}
	if runtime.GOOS != "windows" {
		if perm := st.Mode().Perm(); perm != 0o700 {
			t.Fatalf("mode %o, want 700", perm)
		}
	}
}

func TestDataDirExistingIsReused(t *testing.T) {
	base := t.TempDir()
	overrideUserConfigDir(t, base)

	first, err := DataDir()
	if err != nil {
		t.Fatal(err)
	}
	second, err := DataDir()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatalf("got %q then %q", first, second)
	}
}

func TestDataDirConfigDirError(t *testing.T) {
	old := userConfigDir
	userConfigDir = func() (string, error) { return "", os.ErrNotExist }
	t.Cleanup(func() { userConfigDir = old })

	if _, err := DataDir(); err == nil {
		t.Fatal("expected error")
	}
}

func TestSSHDir(t *testing.T) {
	home := t.TempDir()
	old := userHomeDir
	userHomeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { userHomeDir = old })

	d, err := SSHDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".ssh"); d != want {
		t.Fatalf("got %q, want %q", d, want)
	}
	if _, err := os.Stat(d); !os.IsNotExist(err) {
		t.Fatalf("SSHDir must not create the directory, stat err = %v", err)
	}
}

func overrideUserConfigDir(t *testing.T, dir string) {
	t.Helper()
	old := userConfigDir
	userConfigDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() { userConfigDir = old })
}
