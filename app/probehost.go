package app

import (
	"context"
	"slices"

	"github.com/idsulik/rossh/internal/core"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/probe"
)

// ProbeHost checks one host again: it logs in, reads authorized_keys and
// returns the result, together with the results of the host's other
// aliases (the same server is dialed once). The results replace the host's
// entries from the latest probe, so the audit and the rotation preview see
// them. It is refused while a full probe (StartProbe) is running.
func (a *App) ProbeHost(hostID string) ([]probe.HostResult, error) {
	b, ctx, err := a.backend()
	if err != nil {
		return nil, err
	}
	if a.probing.Load() {
		return nil, ErrProbeRunning
	}
	run, err := b.probeOne(hostID)
	if err != nil {
		return nil, err
	}
	m := run(ctx, nil)
	out := nonNil(m.Hosts)
	for i := range out {
		out[i].TrustedLocal = nonNil(out[i].TrustedLocal)
		out[i].Keys = nonNil(out[i].Keys)
		a.recordProbe(out[i])
	}
	return out, nil
}

// sameServer returns the host with this ID and every other alias of the
// same server, in inventory order (the original first).
func sameServer(hosts []inventory.Host, id string) ([]inventory.Host, error) {
	return core.SameServer(hosts, id)
}

func (r *realBackend) probeOne(hostID string) (probeRun, error) {
	run, err := r.Probe(1, func(hosts []inventory.Host) ([]inventory.Host, error) {
		return core.SameServer(hosts, hostID)
	})
	if err != nil {
		return nil, err
	}
	return probeRun(run), nil
}

func (d *demoBackend) probeOne(hostID string) (probeRun, error) {
	d.mu.Lock()
	local := slices.Clone(d.keys)
	group, err := sameServer(d.inventoryLocked(), hostID)
	var dhs []*demoHost
	if err == nil {
		for _, h := range group {
			for _, dh := range d.hosts {
				if dh.host.ID == h.ID {
					dhs = append(dhs, dh)
				}
			}
		}
	}
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, onResult func(probe.HostResult)) probe.Matrix {
		results := make([]probe.HostResult, 0, len(dhs))
		for _, dh := range dhs {
			r := d.probeHost(ctx, dh, local)
			results = append(results, r)
			if onResult != nil {
				onResult(r)
			}
		}
		return probe.Matrix{Keys: local, Hosts: results}
	}, nil
}
