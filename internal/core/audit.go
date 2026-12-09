package core

import (
	"sort"
	"time"

	"github.com/idsulik/rossh/internal/authkeys"
	"github.com/idsulik/rossh/internal/inventory"
	"github.com/idsulik/rossh/internal/keys"
	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// Key classifications in an AuditReport.
const (
	// AuditYours: the key is one of the local keys in ~/.ssh.
	AuditYours = "yours"
	// AuditYoursElsewhere: the key is not on this machine, but an earlier
	// rotation replaced it, so it was the user's key once.
	AuditYoursElsewhere = "yours_elsewhere"
	// AuditUnknown: rossh does not know whose key this is.
	AuditUnknown = "unknown"
)

// AuditReport lists every key found in authorized_keys on the hosts of the
// latest probe, grouped by key. It is built from the probe's results; no
// host is contacted to build it.
type AuditReport struct {
	Keys []AuditKey `json:"keys"`
	// Scanned counts the hosts whose authorized_keys was read.
	Scanned int `json:"scanned"`
	// Unread lists the hosts whose authorized_keys could not be read (or
	// have not been checked yet), so their keys are missing from Keys.
	Unread []AuditUnread `json:"unread"`
	// Probing reports whether a probe is running, so results may still
	// arrive.
	Probing bool `json:"probing"`
	// ProbedAt is when the latest complete probe ended; zero if none has.
	ProbedAt time.Time `json:"probedAt"`
}

// AuditUnread is a host whose keys are not in the report.
type AuditUnread struct {
	HostID string `json:"hostId"`
	Alias  string `json:"alias"`
	// Reason is the probe's error or unsupported reason; "" while the host
	// has not been checked.
	Reason string `json:"reason"`
}

// AuditKey is one key and the hosts that trust it.
type AuditKey struct {
	Fingerprint string `json:"fingerprint"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	// Comments are the distinct comments on the key's lines.
	Comments []string `json:"comments"`
	// Options are the distinct option strings on the key's lines.
	Options []string `json:"options"`
	// Class is AuditYours, AuditYoursElsewhere or AuditUnknown.
	Class string `json:"class"`
	// LocalPath is the private key file of a key that is AuditYours.
	LocalPath string `json:"localPath"`
	// FormerPath is where an AuditYoursElsewhere key used to be, and
	// FormerJobID the rotation that replaced it.
	FormerPath  string `json:"formerPath"`
	FormerJobID string `json:"formerJobId"`
	// GrantJobID and GrantLabel name the newest rossh grant that added
	// this key to a host, and the label it was given ("" if none).
	GrantJobID string `json:"grantJobId"`
	GrantLabel string `json:"grantLabel"`
	// Expires is the latest expiry date (YYYY-MM-DD) of the key's lines
	// when every line has an expiry-time option, or "". Expired reports
	// that every line has expired.
	Expires string      `json:"expires"`
	Expired bool        `json:"expired"`
	Hosts   []AuditHost `json:"hosts"`
}

// AuditHost is a host whose authorized_keys holds a key.
type AuditHost struct {
	HostID   string `json:"hostId"`
	Alias    string `json:"alias"`
	Endpoint string `json:"endpoint"`
	// Lines counts the lines with this key in the file.
	Lines int `json:"lines"`
	// Options are the distinct options on those lines.
	Options []string `json:"options"`
	// AuthedWith reports whether the probe logged in with this key.
	AuthedWith bool `json:"authedWith"`
	// OtherKeys counts the other distinct keys in the file, and
	// OtherLocal those of them that are local keys.
	OtherKeys  int `json:"otherKeys"`
	OtherLocal int `json:"otherLocal"`
	// Unsupported is the probe's reason why rossh cannot edit this host's
	// keys safely, or "".
	Unsupported string `json:"unsupported"`
	// Expires is the latest expiry date (YYYY-MM-DD) of the key's lines in
	// this file when each has an expiry-time option, or "". Expired
	// reports that all of them have expired.
	Expires string `json:"expires"`
	Expired bool   `json:"expired"`
}

// BuildAudit groups the keys of results by fingerprint. Duplicate hosts
// (another alias of a server already listed) are left out, so each server
// counts once.
func BuildAudit(hosts []inventory.Host, results map[string]probe.HostResult, local []keys.LocalKey, jobs []*rotation.Job) AuditReport {
	return BuildAuditAt(hosts, results, local, jobs, time.Now())
}

// BuildAuditAt is BuildAudit with expiry judged at now.
func BuildAuditAt(hosts []inventory.Host, results map[string]probe.HostResult, local []keys.LocalKey, jobs []*rotation.Job, now time.Time) AuditReport {
	rep := AuditReport{Keys: []AuditKey{}, Unread: []AuditUnread{}}
	// Every line of a key must expire for the key (or host) to show an
	// expiry; permanent marks a key with a line that never expires.
	type expiry struct {
		latest    time.Time
		permanent bool
		any       bool
	}
	keyExpiry := map[string]*expiry{}

	cls := NewKeyClassifier(local, jobs)
	localPath := cls.local

	byFP := map[string]*AuditKey{}
	var order []string
	for _, h := range hosts {
		if h.DuplicateOf != "" {
			continue
		}
		r, ok := results[h.ID]
		switch {
		case !ok:
			rep.Unread = append(rep.Unread, AuditUnread{HostID: h.ID, Alias: h.Alias})
			continue
		case !r.Reachable || r.Error != "" || (r.Unsupported != "" && len(r.Keys) == 0):
			reason := r.Error
			if r.Unsupported != "" {
				reason = r.Unsupported
			}
			rep.Unread = append(rep.Unread, AuditUnread{HostID: h.ID, Alias: h.Alias, Reason: reason})
			continue
		}
		rep.Scanned++

		// Group the host's lines by key.
		type hostKey struct {
			entries []probe.KeyEntry
		}
		perKey := map[string]*hostKey{}
		var keysHere []string
		for _, e := range r.Keys {
			hk, ok := perKey[e.Fingerprint]
			if !ok {
				hk = &hostKey{}
				perKey[e.Fingerprint] = hk
				keysHere = append(keysHere, e.Fingerprint)
			}
			hk.entries = append(hk.entries, e)
		}
		localHere := 0
		for _, fp := range keysHere {
			if _, ok := localPath[fp]; ok {
				localHere++
			}
		}

		for _, fp := range keysHere {
			hk := perKey[fp]
			first := hk.entries[0]
			ak, ok := byFP[fp]
			if !ok {
				ak = &AuditKey{
					Fingerprint: fp,
					Type:        first.Type,
					Bits:        first.Bits,
					Comments:    []string{},
					Options:     []string{},
					Class:       AuditUnknown,
					Hosts:       []AuditHost{},
				}
				m := cls.Classify(fp)
				ak.Class, ak.LocalPath, ak.FormerPath, ak.FormerJobID = m.Class, m.LocalPath, m.FormerPath, m.FormerJobID
				ak.GrantJobID, ak.GrantLabel = m.GrantJobID, m.GrantLabel
				byFP[fp] = ak
				order = append(order, fp)
			}
			ah := AuditHost{
				HostID:      h.ID,
				Alias:       h.Alias,
				Endpoint:    h.Endpoint,
				Lines:       len(hk.entries),
				Options:     []string{},
				AuthedWith:  r.AuthedWith == fp,
				OtherKeys:   len(keysHere) - 1,
				OtherLocal:  localHere,
				Unsupported: r.Unsupported,
			}
			if _, ok := localPath[fp]; ok {
				ah.OtherLocal--
			}
			ke := keyExpiry[fp]
			if ke == nil {
				ke = &expiry{}
				keyExpiry[fp] = ke
			}
			var hostLatest time.Time
			hostPermanent := false
			for _, e := range hk.entries {
				ak.Comments = appendUnique(ak.Comments, e.Comment)
				ak.Options = appendUnique(ak.Options, e.Options)
				ah.Options = appendUnique(ah.Options, e.Options)
				t, ok := authkeys.ExpiryTime(e.Options, time.Local)
				if !ok {
					hostPermanent, ke.permanent = true, true
					continue
				}
				ke.any = true
				if t.After(hostLatest) {
					hostLatest = t
				}
				if t.After(ke.latest) {
					ke.latest = t
				}
			}
			if !hostPermanent && !hostLatest.IsZero() {
				ah.Expires, ah.Expired = hostLatest.Format(time.DateOnly), !hostLatest.After(now)
			}
			ak.Hosts = append(ak.Hosts, ah)
		}
	}

	for _, fp := range order {
		ak := byFP[fp]
		if ke := keyExpiry[fp]; ke != nil && ke.any && !ke.permanent {
			ak.Expires, ak.Expired = ke.latest.Format(time.DateOnly), !ke.latest.After(now)
		}
		rep.Keys = append(rep.Keys, *ak)
	}
	sort.SliceStable(rep.Keys, func(i, j int) bool { return len(rep.Keys[i].Hosts) > len(rep.Keys[j].Hosts) })
	return rep
}

// KeyMatch says what a key is to this machine, by fingerprint: one of the
// local keys, an old key that a rossh rotation replaced, or unknown.
type KeyMatch struct {
	// Class is AuditYours, AuditYoursElsewhere or AuditUnknown.
	Class string `json:"class"`
	// LocalPath is the private key file of an AuditYours key.
	LocalPath string `json:"localPath"`
	// FormerPath is where an AuditYoursElsewhere key used to be, and
	// FormerJobID and FormerJobAt the rotation that replaced it.
	FormerPath  string    `json:"formerPath"`
	FormerJobID string    `json:"formerJobId"`
	FormerJobAt time.Time `json:"formerJobAt"`
	// GrantJobID and GrantLabel name the newest rossh grant (not reverted)
	// that added the key to a host, whatever its Class.
	GrantJobID string `json:"grantJobId"`
	GrantLabel string `json:"grantLabel"`
}

// KeyClassifier classifies keys by fingerprint against the local keys and
// the old keys of past rotations. The audit and the accounts' key lists
// share it, so a key is classified the same way everywhere.
type KeyClassifier struct {
	local   map[string]string // fingerprint → private path
	formers map[string]former // fingerprint → newest rotation that replaced it
	grants  map[string]former // fingerprint → newest grant that added it (path: label)
}

type former struct {
	path  string
	jobID string
	at    time.Time
}

// NewKeyClassifier builds a classifier from the local keys and the jobs.
// The first local key with a fingerprint (in the given order) gives its
// path; the newest rotation that replaced a key names it.
func NewKeyClassifier(local []keys.LocalKey, jobs []*rotation.Job) *KeyClassifier {
	c := &KeyClassifier{local: map[string]string{}, formers: map[string]former{}, grants: map[string]former{}}
	for _, k := range local {
		if k.Fingerprint != "" {
			if _, ok := c.local[k.Fingerprint]; !ok {
				c.local[k.Fingerprint] = k.PrivatePath
			}
		}
	}
	sorted := append([]*rotation.Job(nil), jobs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i] == nil || sorted[j] == nil {
			return sorted[j] == nil && sorted[i] != nil
		}
		return sorted[i].CreatedAt.After(sorted[j].CreatedAt)
	})
	for _, j := range sorted {
		if j != nil && j.IsGrant() && j.Grant != nil && j.State != rotation.JobReverted && grantAddedAnywhere(j) {
			for _, k := range j.Grant.Keys {
				if _, ok := c.grants[k.Fingerprint]; !ok {
					c.grants[k.Fingerprint] = former{j.Grant.Label, j.ID, j.CreatedAt}
				}
			}
		}
		if j == nil || !j.IsRotate() || j.OldKey.Fingerprint == "" {
			continue
		}
		if _, ok := c.formers[j.OldKey.Fingerprint]; !ok {
			c.formers[j.OldKey.Fingerprint] = former{j.OldKey.PrivatePath, j.ID, j.CreatedAt}
		}
	}
	return c
}

// grantAddedAnywhere reports whether a grant job added (or may have added)
// its keys to at least one host.
func grantAddedAnywhere(j *rotation.Job) bool {
	for _, h := range j.Hosts {
		if len(h.GrantLines) > 0 && (h.State == rotation.HostDone || h.State == rotation.HostPartial || h.State == rotation.HostGranting) {
			return true
		}
	}
	return false
}

// Classify returns what the key with fingerprint fp is to this machine.
func (c *KeyClassifier) Classify(fp string) KeyMatch {
	m := c.classify(fp)
	if g, ok := c.grants[fp]; ok && fp != "" {
		m.GrantJobID, m.GrantLabel = g.jobID, g.path
	}
	return m
}

func (c *KeyClassifier) classify(fp string) KeyMatch {
	if fp == "" {
		return KeyMatch{Class: AuditUnknown}
	}
	if p, ok := c.local[fp]; ok {
		return KeyMatch{Class: AuditYours, LocalPath: p}
	}
	if f, ok := c.formers[fp]; ok {
		return KeyMatch{Class: AuditYoursElsewhere, FormerPath: f.path, FormerJobID: f.jobID, FormerJobAt: f.at}
	}
	return KeyMatch{Class: AuditUnknown}
}

func appendUnique(s []string, v string) []string {
	if v == "" {
		return s
	}
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}
