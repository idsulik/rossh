package core

import (
	"testing"
	"time"

	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

const (
	auditKeyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMBPyhj1EPg0j85JnReLtP5xoOt1jZuNvlk0KbMH9gnt bob@laptop"
	auditKeyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+rURAHhd7sQWfxOIpbQ8TQV7saHNa1JCzFG4VAVPdF carol@desk"
)

func TestBuildAuditExpiryAndGrantLabel(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.Local)
	hosts := []inventory.Host{{ID: "config:a", Alias: "a"}, {ID: "config:b", Alias: "b"}}
	results := map[string]probe.HostResult{
		"config:a": {HostID: "config:a", Reachable: true, Keys: probe.KeyEntries([]byte(
			`expiry-time="20270131" ` + auditKeyA + "\n" + `from="10.0.0.1",expiry-time="20261201" ` + auditKeyB + "\n"))},
		"config:b": {HostID: "config:b", Reachable: true, Keys: probe.KeyEntries([]byte(
			`expiry-time="20270301" ` + auditKeyA + "\n" + auditKeyB + "\n"))},
	}
	fpA := results["config:a"].Keys[0].Fingerprint
	fpB := results["config:a"].Keys[1].Fingerprint
	grant := &rotation.Job{
		ID: "20261208T000000Z-aaaa0000", Kind: rotation.JobKindGrant, State: rotation.JobCompleted, CreatedAt: now.Add(-time.Hour),
		Grant: &rotation.GrantRecord{Label: "Bob, OPS-77", Keys: []rotation.GrantedKey{{Fingerprint: fpA}}},
		Hosts: []rotation.HostJob{{HostID: "config:a", State: rotation.HostDone, GrantLines: []string{"x"}}},
	}
	reverted := &rotation.Job{
		ID: "20261208T010000Z-bbbb0000", Kind: rotation.JobKindGrant, State: rotation.JobReverted, CreatedAt: now,
		Grant: &rotation.GrantRecord{Label: "reverted", Keys: []rotation.GrantedKey{{Fingerprint: fpB}}},
		Hosts: []rotation.HostJob{{HostID: "config:a", State: rotation.HostRolledBack, GrantLines: []string{"x"}}},
	}
	rep := BuildAuditAt(hosts, results, nil, []*rotation.Job{grant, reverted}, now)
	keys := map[string]AuditKey{}
	for _, k := range rep.Keys {
		keys[k.Fingerprint] = k
	}
	a, b := keys[fpA], keys[fpB]
	if a.Expires != "2027-03-01" || a.Expired || a.GrantJobID != grant.ID || a.GrantLabel != "Bob, OPS-77" {
		t.Errorf("key A: expires %q expired %v grant %q %q", a.Expires, a.Expired, a.GrantJobID, a.GrantLabel)
	}
	if b.Expires != "" || b.Expired || b.GrantJobID != "" {
		t.Errorf("key B (one line permanent, grant reverted): expires %q expired %v grant %q", b.Expires, b.Expired, b.GrantJobID)
	}
	for _, h := range b.Hosts {
		switch h.HostID {
		case "config:a":
			if h.Expires != "2026-12-01" || !h.Expired {
				t.Errorf("B on a: %q %v", h.Expires, h.Expired)
			}
		case "config:b":
			if h.Expires != "" || h.Expired {
				t.Errorf("B on b: %q %v", h.Expires, h.Expired)
			}
		}
	}
	for _, h := range a.Hosts {
		if h.Expired || h.Expires == "" {
			t.Errorf("A on %s: %q %v", h.HostID, h.Expires, h.Expired)
		}
	}
}
