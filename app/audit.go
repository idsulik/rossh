package app

import (
	"errors"
	"strings"
	"time"

	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// Key classifications in an AuditReport.
const (
	// AuditYours: the key is one of the local keys in ~/.ssh.
	AuditYours = core.AuditYours
	// AuditYoursElsewhere: the key is not on this machine, but an earlier
	// rotation replaced it, so it was the user's key once.
	AuditYoursElsewhere = core.AuditYoursElsewhere
	// AuditUnknown: rossh does not know whose key this is.
	AuditUnknown = core.AuditUnknown
)

// AuditReport lists every key found in authorized_keys on the hosts of the
// latest probe, grouped by key (see core.AuditReport).
type AuditReport = core.AuditReport

// AuditUnread is a host whose keys are not in the report.
type AuditUnread = core.AuditUnread

// AuditKey is one key and the hosts that trust it.
type AuditKey = core.AuditKey

// AuditHost is a host whose authorized_keys holds a key.
type AuditHost = core.AuditHost

// probeState keeps the results of the latest probe for the audit.
type probeState struct {
	results  map[string]probe.HostResult
	probedAt time.Time
}

// Audit groups the keys found by the latest probe by key, with the hosts
// each key is on and whose key it is. Run a probe (StartProbe) first; the
// report covers the results that have arrived so far.
func (a *App) Audit() (AuditReport, error) {
	b, _, err := a.backend()
	if err != nil {
		return AuditReport{}, err
	}
	hosts, err := b.listHosts()
	if err != nil {
		return AuditReport{}, err
	}
	local, err := b.listKeys()
	if err != nil {
		return AuditReport{}, err
	}
	jobs, err := b.listJobs()
	if err != nil {
		return AuditReport{}, err
	}
	a.mu.Lock()
	results := make(map[string]probe.HostResult, len(a.probed.results))
	for id, r := range a.probed.results {
		results[id] = r
	}
	probedAt := a.probed.probedAt
	a.mu.Unlock()

	rep := core.BuildAudit(hosts, results, local, jobs)
	rep.Probing = a.probing.Load()
	rep.ProbedAt = probedAt
	return rep, nil
}

// StartRemoval starts removing a key (by SHA256 fingerprint) from the
// authorized_keys of the given hosts, and returns the new job's ID as soon
// as the job is saved. Each host is changed only when the lockout guards
// pass; progress arrives as EventJobUpdate. "Revoke everywhere" is a
// removal from every host whose file holds the key.
func (a *App) StartRemoval(req rotation.RemoveRequest) (string, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return "", err
	}
	req.Fingerprint = strings.TrimSpace(req.Fingerprint)
	if req.Fingerprint == "" {
		return "", errors.New("no key selected")
	}
	if len(req.HostIDs) == 0 {
		return "", errors.New("no hosts selected")
	}
	return b.startRemoval(ctx, req)
}

// recordProbe keeps one probe result for the audit.
func (a *App) recordProbe(r probe.HostResult) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.probed.results == nil {
		a.probed.results = map[string]probe.HostResult{}
	}
	a.probed.results[r.HostID] = r
}

// resetProbe forgets the results of the previous probe when a new one
// starts.
func (a *App) resetProbe() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.probed.results = map[string]probe.HostResult{}
}

// probeDone records the end of a probe.
func (a *App) probeDone(m probe.Matrix) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.probed.results == nil {
		a.probed.results = map[string]probe.HostResult{}
	}
	for _, r := range m.Hosts {
		a.probed.results[r.HostID] = r
	}
	a.probed.probedAt = time.Now().UTC()
}
