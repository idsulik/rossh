//go:build integration

package integration

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	tclog "github.com/testcontainers/testcontainers-go/log"
)

func TestMain(m *testing.M) {
	cleanup, err := isolateDockerConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Container lifecycle logs drown out test results; failures are
	// reported through the tests themselves.
	tclog.SetDefault(tclog.NewNoopLogger())
	code := m.Run()
	cleanup()
	os.Exit(code)
}

// isolateDockerConfig points DOCKER_CONFIG at an empty directory unless it
// is already set, so testcontainers never reads the user's Docker
// credentials or runs credential helpers (such as the macOS keychain). The
// images used here are public or built locally. The Docker endpoint of the
// current context is resolved first and exported as DOCKER_HOST, since the
// empty config no longer names that context.
func isolateDockerConfig() (func(), error) {
	if os.Getenv("DOCKER_CONFIG") != "" {
		return func() {}, nil
	}
	if os.Getenv("DOCKER_HOST") == "" {
		if host := currentContextHost(); host != "" {
			if err := os.Setenv("DOCKER_HOST", host); err != nil {
				return nil, err
			}
		}
	}
	dir, err := os.MkdirTemp("", "rossh-docker-config")
	if err != nil {
		return nil, fmt.Errorf("create empty DOCKER_CONFIG: %w", err)
	}
	if err := os.Setenv("DOCKER_CONFIG", dir); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return func() { os.RemoveAll(dir) }, nil
}

// currentContextHost returns the Docker endpoint of the active Docker CLI
// context, or "" if the CLI is unavailable. Inspecting a context does not
// involve credential helpers.
func currentContextHost() string {
	out, err := exec.Command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
