package app

import (
	"errors"

	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// PreviewRotation is a dry run of StartRotation: for each selected host,
// the authorized_keys lines that would be added and removed, computed from
// the latest probe's read of the file, every configured account with what
// the run would do there (Accounts: selected or not, selectable or not and
// why), and the local file and ssh_config changes that finishing the
// rotation would make. Nothing is changed and no host is contacted; the
// accounts' key lists are read fresh. Start reads everything again. ReadAt in the result is
// when that probe ended (zero while the first probe is still running).
func (a *App) PreviewRotation(req rotation.StartRequest) (rotation.Preview, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return rotation.Preview{}, err
	}
	if req.KeyPath == "" {
		return rotation.Preview{}, errors.New("no key selected")
	}
	req.Passphrase = "" // not needed for a preview
	local, err := b.listKeys()
	if err != nil {
		return rotation.Preview{}, err
	}
	a.mu.Lock()
	m := probe.Matrix{Keys: local}
	for _, r := range a.probed.results {
		m.Hosts = append(m.Hosts, r)
	}
	readAt := a.probed.probedAt
	a.mu.Unlock()

	p, err := b.previewRotation(ctx, req, m)
	if err != nil {
		return rotation.Preview{}, err
	}
	p.ReadAt = readAt
	p.Hosts = nonNil(p.Hosts)
	p.Accounts = nonNilPlans(p.Accounts)
	p.Warnings = nonNil(p.Warnings)
	p.Local.ConfigEdits = nonNil(p.Local.ConfigEdits)
	p.Local.ManualHosts = nonNil(p.Local.ManualHosts)
	for i := range p.Hosts {
		p.Hosts[i].Lines = nonNil(p.Hosts[i].Lines)
	}
	return p, nil
}
