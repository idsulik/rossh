package sshconfig

import (
	"path/filepath"
	"strconv"
	"strings"
)

// HostConfig holds the effective settings for one host alias.
type HostConfig struct {
	Alias    string
	HostName string
	User     string
	Port     int

	// IdentityFiles are expanded (~, %d, %h, %r, %u, %%), in order, deduped.
	IdentityFiles  []string
	IdentitiesOnly bool
	IdentityAgent  string
	// ProxyJump lists the jump hosts in order; nil if none or "none".
	ProxyJump           []string
	ProxyCommand        string
	UserKnownHostsFiles []string

	// HasMatch is set when any file contributing to this host contains a
	// Match section, which rossh does not evaluate.
	HasMatch bool
}

// defaultIdentityNames are the identities assumed under ~/.ssh when no
// IdentityFile applies to a host. Only those that exist are used later.
var defaultIdentityNames = []string{"id_ed25519", "id_ecdsa", "id_rsa"}

// Hosts returns the concrete aliases named on Host lines, in file order and
// without duplicates. Patterns containing wildcards and negated patterns are
// left out.
func (c *Config) Hosts() []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range c.Blocks {
		if b.IsMatch {
			continue
		}
		for _, p := range b.Patterns {
			if p == "" || strings.HasPrefix(p, "!") || strings.ContainsAny(p, "*?") {
				continue
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// Resolve computes the effective settings for alias. The first value obtained
// for a keyword wins, except IdentityFile and UserKnownHostsFile, which
// accumulate across all matching blocks. Match sections are skipped.
func (c *Config) Resolve(alias string) HostConfig {
	hc := HostConfig{Alias: alias}

	var (
		hostNameSet, userSet, portSet, identitiesOnlySet, agentSet, proxySet bool
		rawIdentities, rawKnownHosts                                         []string
		contributing                                                         = map[string]bool{}
	)

	for _, b := range c.Blocks {
		if !b.applies(alias) {
			continue
		}
		contributing[b.File] = true
		for _, d := range b.Directives {
			if len(d.Args) == 0 {
				continue
			}
			arg := d.Args[0]
			switch d.Key {
			case "hostname":
				if !hostNameSet {
					hostNameSet = true
					hc.HostName = expandHostName(arg, alias)
				}
			case "user":
				if !userSet {
					userSet = true
					hc.User = arg
				}
			case "port":
				if !portSet {
					if n, err := strconv.Atoi(arg); err == nil && n > 0 && n <= 65535 {
						portSet = true
						hc.Port = n
					}
				}
			case "identitiesonly":
				if !identitiesOnlySet {
					if v, ok := parseYesNo(arg); ok {
						identitiesOnlySet = true
						hc.IdentitiesOnly = v
					}
				}
			case "identityagent":
				if !agentSet {
					agentSet = true
					hc.IdentityAgent = arg
				}
			case "proxyjump":
				// ProxyJump and ProxyCommand exclude each other; the first
				// one seen wins, as in OpenSSH.
				if !proxySet {
					proxySet = true
					hc.ProxyJump = parseProxyJump(arg)
				}
			case "proxycommand":
				if !proxySet {
					proxySet = true
					if !strings.EqualFold(arg, "none") {
						hc.ProxyCommand = arg
					}
				}
			case "identityfile":
				rawIdentities = append(rawIdentities, arg)
			case "userknownhostsfile":
				rawKnownHosts = append(rawKnownHosts, d.Args...)
			}
		}
	}

	if hc.HostName == "" {
		hc.HostName = alias
	}
	if hc.Port == 0 {
		hc.Port = 22
	}
	if hc.User == "" {
		hc.User = currentUser
	}

	if len(rawIdentities) == 0 {
		for _, name := range defaultIdentityNames {
			hc.IdentityFiles = append(hc.IdentityFiles, filepath.Join(home, ".ssh", name))
		}
	} else {
		hc.IdentityFiles = expandPaths(rawIdentities, &hc)
	}
	hc.UserKnownHostsFiles = expandPaths(rawKnownHosts, &hc)
	if hc.IdentityAgent != "" {
		hc.IdentityAgent = expandPath(hc.IdentityAgent, &hc)
	}

	hc.HasMatch = c.anyMatch(contributing)
	return hc
}

// applies reports whether the block's settings apply to alias.
func (b *Block) applies(alias string) bool {
	if b.IsMatch || b.never {
		return false
	}
	for _, g := range b.guards {
		if !matchPatterns(alias, g) {
			return false
		}
	}
	if b.Patterns != nil && !matchPatterns(alias, b.Patterns) {
		return false
	}
	return true
}

// anyMatch reports whether any contributing file, or any file that includes
// one of them directly or indirectly, contains a Match section.
func (c *Config) anyMatch(contributing map[string]bool) bool {
	if len(c.MatchFiles) == 0 {
		return false
	}
	// Walk up through every includer of every contributing file.
	visited := map[string]bool{}
	var queue []string
	for f := range contributing {
		queue = append(queue, f)
	}
	for len(queue) > 0 {
		f := queue[0]
		queue = queue[1:]
		if visited[f] {
			continue
		}
		visited[f] = true
		if c.MatchFiles[f] {
			return true
		}
		queue = append(queue, c.parents[f]...)
	}
	return false
}

// matchPatterns applies an OpenSSH Host pattern list to name: a negated
// pattern that matches rejects the name, otherwise any positive match accepts
// it. Matching is case-insensitive.
func matchPatterns(name string, patterns []string) bool {
	name = strings.ToLower(name)
	matched := false
	for _, p := range patterns {
		negated := strings.HasPrefix(p, "!")
		if negated {
			p = p[1:]
		}
		if wildcardMatch(strings.ToLower(p), name) {
			if negated {
				return false
			}
			matched = true
		}
	}
	return matched
}

// wildcardMatch matches s against pattern, where '*' matches any run of
// characters and '?' matches exactly one.
func wildcardMatch(pattern, s string) bool {
	px, sx := 0, 0
	starPx, starSx := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && pattern[px] == '*':
			starPx, starSx = px, sx
			px++
		case px < len(pattern) && (pattern[px] == '?' || pattern[px] == s[sx]):
			px++
			sx++
		case starPx >= 0:
			starSx++
			px, sx = starPx+1, starSx
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}

func parseYesNo(s string) (bool, bool) {
	switch strings.ToLower(s) {
	case "yes", "true":
		return true, true
	case "no", "false":
		return false, true
	}
	return false, false
}

// parseProxyJump splits a comma-separated jump list; "none" yields nil.
func parseProxyJump(s string) []string {
	if strings.EqualFold(s, "none") {
		return nil
	}
	var hops []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hops = append(hops, h)
		}
	}
	return hops
}

// expandHostName expands the tokens allowed in HostName: %h and %%.
func expandHostName(s, alias string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) {
			switch s[i+1] {
			case 'h':
				b.WriteString(alias)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// expandPaths expands each path and removes duplicates, keeping order.
func expandPaths(raw []string, hc *HostConfig) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range raw {
		p := expandPath(r, hc)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// expandPath expands a leading "~" and the tokens %d, %h, %r, %u, %n, %p and
// %%. Unknown tokens are left as written.
func expandPath(s string, hc *HostConfig) string {
	if s == "~" {
		return home
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		return filepath.Join(home, expandTokens(s[2:], hc))
	}
	return expandTokens(s, hc)
}

func expandTokens(s string, hc *HostConfig) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		var v string
		switch s[i+1] {
		case 'd':
			v = home
		case 'h':
			v = hc.HostName
		case 'r':
			v = hc.User
		case 'u':
			v = currentUser
		case 'n':
			v = hc.Alias
		case 'p':
			v = strconv.Itoa(hc.Port)
		case '%':
			v = "%"
		default:
			b.WriteByte(s[i])
			continue
		}
		b.WriteString(v)
		i++
	}
	return b.String()
}
