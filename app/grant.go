package app

import (
	"context"
	"errors"
	"strings"

	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// ParseGrantKeys reads the public keys in pasted text or a .pub file's
// contents, for "Grant access". Each key comes with its type, size,
// fingerprint and comment, and Problem set when it may not be granted (DSA,
// RSA under 2048 bits). Text holding a private key is refused; it is never
// kept, logged or quoted.
func (a *App) ParseGrantKeys(text string) ([]rotation.GrantKey, error) {
	ks, err := rotation.ParseGrantKeys(text, "")
	return nonNil(ks), err
}

// FetchGitHubKeys fetches the public keys GitHub publishes for a login
// (https://github.com/<login>.keys), without a token. Keys without a
// comment get "<login>@github". In demo mode a fictional user answers.
func (a *App) FetchGitHubKeys(login string) ([]rotation.GrantKey, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return nil, err
	}
	ks, err := b.githubKeys(ctx, strings.TrimSpace(login))
	return nonNil(ks), err
}

// PreviewGrant is a dry run of StartGrant: the exact line(s) each selected
// host would get, computed from the latest probe's read of its file and
// SSH version. Nothing is changed and no host is contacted; StartGrant
// reads every file again.
func (a *App) PreviewGrant(req rotation.GrantRequest) (rotation.GrantPreview, error) {
	b, _, err := a.backend()
	if err != nil {
		return rotation.GrantPreview{}, err
	}
	a.mu.Lock()
	var m probe.Matrix
	for _, r := range a.probed.results {
		m.Hosts = append(m.Hosts, r)
	}
	readAt := a.probed.probedAt
	a.mu.Unlock()

	p, err := b.previewGrant(req, m)
	if err != nil {
		return rotation.GrantPreview{}, err
	}
	p.ReadAt = readAt
	p.Keys = nonNil(p.Keys)
	p.Hosts = nonNil(p.Hosts)
	p.Warnings = nonNil(p.Warnings)
	for i := range p.Hosts {
		p.Hosts[i].Lines = nonNil(p.Hosts[i].Lines)
	}
	return p, nil
}

// StartGrant starts adding public keys to the authorized_keys of the given
// hosts and returns the new job's ID as soon as the job is saved. Progress
// arrives as EventJobUpdate. Keys already present are not added again, and
// a key meant to expire is only added on OpenSSH 8.2 or later.
func (a *App) StartGrant(req rotation.GrantRequest) (string, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return "", err
	}
	if len(req.Keys) == 0 {
		return "", errors.New("no key selected")
	}
	if len(req.HostIDs) == 0 {
		return "", errors.New("no hosts selected")
	}
	return b.startGrant(ctx, req)
}

// grantStartSubject identifies the keys of a grant request for its start
// key: their fingerprints in request order, as the job records them.
func grantStartSubject(req rotation.GrantRequest) string {
	var fps []string
	for _, k := range req.Keys {
		ks, err := rotation.ParseGrantKeys(k.PublicKey, "")
		if err != nil || len(ks) != 1 {
			fps = append(fps, "?")
			continue
		}
		fps = append(fps, ks[0].Fingerprint)
	}
	return strings.Join(fps, ",")
}

// grantJobSubject is grantStartSubject for an existing grant job.
func grantJobSubject(j *rotation.Job) string {
	if j.Grant == nil {
		return ""
	}
	var fps []string
	for _, k := range j.Grant.Keys {
		fps = append(fps, k.Fingerprint)
	}
	return strings.Join(fps, ",")
}

func (r *realBackend) githubKeys(ctx context.Context, login string) ([]rotation.GrantKey, error) {
	return r.GitHubKeys(ctx, login)
}

func (r *realBackend) previewGrant(req rotation.GrantRequest, m probe.Matrix) (rotation.GrantPreview, error) {
	return r.PreviewGrant(req, m)
}

func (r *realBackend) startGrant(ctx context.Context, req rotation.GrantRequest) (string, error) {
	return r.startJob(startKey(rotation.JobKindGrant, grantStartSubject(req)), "grant", func(e *rotation.Engine) error {
		_, err := e.StartGrant(ctx, req)
		return err
	})
}
