// Package sshconfig parses OpenSSH client configuration files (ssh_config),
// including Include directives, and resolves the effective settings for a
// host alias the way OpenSSH does.
package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
)

// maxIncludeDepth bounds nested Include processing, which also stops Include
// cycles from recursing forever.
const maxIncludeDepth = 16

// home and currentUser are package variables so tests can override them.
// home is the user's home directory; currentUser is the local login name.
var (
	home        = defaultHome()
	currentUser = defaultUser()
)

func defaultHome() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

func defaultUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		// On Windows the name has the form DOMAIN\user; OpenSSH uses the
		// bare user name.
		if i := strings.LastIndex(name, `\`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	for _, key := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return ""
}

// Directive is one keyword line of a config file.
type Directive struct {
	File string   // path of the file the line is in
	Line int      // 1-based line number within File
	Key  string   // keyword, lowercased
	Args []string // arguments with quotes removed
	Raw  string   // the line exactly as written, without the line terminator
}

// Block is a run of directives that share one condition: the directives at
// the top of a file (Patterns nil), a Host section, or a Match section.
//
// Directives from an included file always live in blocks whose File is that
// included file. When an Include appears inside a Host or Match section, the
// directives that follow it in the including file are placed in a further
// block with the same File, Line, Patterns and IsMatch as the section header.
type Block struct {
	File       string   // path of the file the block is in
	Line       int      // 1-based line of the Host/Match header; 0 for top-level directives
	Patterns   []string // Host patterns; nil for top-level and Match blocks
	IsMatch    bool     // the block is a Match section (skipped by Resolve)
	Directives []Directive

	// guards holds the Host pattern lists of the sections enclosing the
	// Include that brought this block in; every list must match.
	guards [][]string
	// never is set when the block was included from within a Match section,
	// so it never applies.
	never bool
	// synthetic marks a block created implicitly (file top or continuation
	// after an Include); it is dropped if it ends up empty.
	synthetic bool
}

// Config is a parsed ssh_config file together with everything it includes.
type Config struct {
	Root       string          // path passed to Load
	Files      []string        // every file read, in the order first read
	Blocks     []Block         // all blocks in evaluation order
	MatchFiles map[string]bool // files that contain at least one Match line

	// parents maps an included file to every file that includes it.
	parents map[string][]string
}

// Load parses the config file at path and every file it includes. A missing
// root file yields an empty Config and a nil error. Included files that are
// missing or unreadable are ignored, as OpenSSH does.
func Load(path string) (*Config, error) {
	c := &Config{
		Root:       path,
		MatchFiles: map[string]bool{},
		parents:    map[string][]string{},
	}
	p := &parser{cfg: c, sshDir: filepath.Join(home, ".ssh"), seen: map[string]bool{}}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return c, nil
		}
		return nil, fmt.Errorf("read ssh config %s: %w", path, err)
	}
	p.parseData(path, data, 0, nil, false)
	return c, nil
}

type parser struct {
	cfg    *Config
	sshDir string
	seen   map[string]bool
}

// parseData parses the contents of one file. guards and never describe the
// section that contains the Include which brought the file in.
func (p *parser) parseData(file string, data []byte, depth int, guards [][]string, never bool) {
	if !p.seen[file] {
		p.seen[file] = true
		p.cfg.Files = append(p.cfg.Files, file)
	}

	cur := p.push(Block{File: file, guards: guards, never: never, synthetic: true})

	text := string(data)
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		p.dropIfEmpty(cur)
		return
	}
	for i, raw := range strings.Split(text, "\n") {
		lineNo := i + 1
		raw = strings.TrimSuffix(raw, "\r")
		line := raw
		if i == 0 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		key, rest, ok := splitKeyword(line)
		if !ok {
			continue
		}

		switch key {
		case "host":
			p.dropIfEmpty(cur)
			patterns := splitArgs(rest)
			if patterns == nil {
				patterns = []string{}
			}
			cur = p.push(Block{File: file, Line: lineNo, Patterns: patterns, guards: guards, never: never})
			continue
		case "match":
			p.dropIfEmpty(cur)
			p.cfg.MatchFiles[file] = true
			cur = p.push(Block{File: file, Line: lineNo, IsMatch: true, guards: guards, never: never})
			continue
		}

		d := Directive{File: file, Line: lineNo, Key: key, Raw: raw}
		if rawRestKeys[key] {
			if r := strings.TrimRight(rest, " \t"); r != "" {
				d.Args = []string{r}
			}
		} else {
			d.Args = splitArgs(rest)
		}
		p.cfg.Blocks[cur].Directives = append(p.cfg.Blocks[cur].Directives, d)

		if key == "include" {
			hdr := p.cfg.Blocks[cur]
			childGuards := guards
			if hdr.Patterns != nil {
				childGuards = append(append([][]string(nil), guards...), hdr.Patterns)
			}
			childNever := never || hdr.IsMatch
			p.include(file, d.Args, depth, childGuards, childNever)
			cur = p.push(Block{
				File: file, Line: hdr.Line, Patterns: hdr.Patterns, IsMatch: hdr.IsMatch,
				guards: guards, never: never, synthetic: true,
			})
		}
	}
	p.dropIfEmpty(cur)
}

// include processes the arguments of an Include directive found in file.
func (p *parser) include(file string, args []string, depth int, guards [][]string, never bool) {
	if depth+1 > maxIncludeDepth {
		return
	}
	for _, arg := range args {
		pattern := expandTilde(arg)
		pattern = filepath.FromSlash(pattern)
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(p.sshDir, pattern)
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil || info.IsDir() {
				continue
			}
			data, err := os.ReadFile(m)
			if err != nil {
				continue
			}
			if m != p.cfg.Root && !slices.Contains(p.cfg.parents[m], file) {
				p.cfg.parents[m] = append(p.cfg.parents[m], file)
			}
			p.parseData(m, data, depth+1, guards, never)
		}
	}
}

// push appends b to the block list and returns its index.
func (p *parser) push(b Block) int {
	p.cfg.Blocks = append(p.cfg.Blocks, b)
	return len(p.cfg.Blocks) - 1
}

// dropIfEmpty removes the block at idx if it is an implicit block without
// directives and is still the last block.
func (p *parser) dropIfEmpty(idx int) {
	b := p.cfg.Blocks[idx]
	if b.synthetic && len(b.Directives) == 0 && idx == len(p.cfg.Blocks)-1 {
		p.cfg.Blocks = p.cfg.Blocks[:idx]
	}
}

// rawRestKeys are keywords whose value is the rest of the line, taken
// verbatim rather than split into arguments.
var rawRestKeys = map[string]bool{
	"proxycommand":      true,
	"localcommand":      true,
	"remotecommand":     true,
	"knownhostscommand": true,
}

// splitKeyword extracts the lowercased keyword and the remaining argument
// text from a line. Both "Key Value" and "Key=Value" forms are accepted.
// ok is false for blank lines and comments.
func splitKeyword(line string) (key, rest string, ok bool) {
	s := strings.TrimLeft(line, " \t")
	if s == "" || s[0] == '#' {
		return "", "", false
	}
	end := strings.IndexAny(s, " \t=")
	if end < 0 {
		return strings.ToLower(s), "", true
	}
	key = strings.ToLower(s[:end])
	if key == "" {
		return "", "", false
	}
	s = strings.TrimLeft(s[end:], " \t")
	if strings.HasPrefix(s, "=") {
		s = strings.TrimLeft(s[1:], " \t")
	}
	return key, s, true
}

// splitArgs splits argument text into words following OpenSSH's rules:
// words are separated by spaces or tabs, single or double quotes group
// words, a backslash escapes a quote, a backslash, or (outside quotes) a
// space, and an unquoted '#' at the start of a word begins a comment. Other
// backslashes are literal, so Windows paths survive unchanged.
func splitArgs(s string) []string {
	var args []string
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) || s[i] == '#' {
			return args
		}
		var b strings.Builder
		var quote byte
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				n := s[i+1]
				if n == '\'' || n == '"' || n == '\\' || (quote == 0 && n == ' ') {
					b.WriteByte(n)
					i++
					continue
				}
				b.WriteByte(c)
				continue
			}
			if quote == 0 {
				if c == ' ' || c == '\t' {
					break
				}
				if c == '"' || c == '\'' {
					quote = c
					continue
				}
				b.WriteByte(c)
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			b.WriteByte(c)
		}
		args = append(args, b.String())
	}
}

// expandTilde replaces a leading "~" or "~/" (or "~\") with the home directory.
func expandTilde(s string) string {
	if s == "~" {
		return home
	}
	if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		return filepath.Join(home, s[2:])
	}
	return s
}
