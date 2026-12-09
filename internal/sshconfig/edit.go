package sshconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EditKind is the kind of change an Edit makes to a config file.
type EditKind string

const (
	// EditInsertAfter inserts Text as a new line after line Line.
	EditInsertAfter EditKind = "insert_after"
	// EditDelete removes line Line, whose content must equal Text.
	EditDelete EditKind = "delete"
	// EditAppendBlock appends the lines of Text at the end of the file. Line
	// is the number of lines the file had when the edit was planned.
	EditAppendBlock EditKind = "append_block"
)

// Edit is one planned change to an ssh_config file. Line numbers refer to the
// file as it was when the edits were planned.
type Edit struct {
	File string   // path of the file to change
	Line int      // 1-based anchor line; 0 means the start of the file
	Kind EditKind // what to do at Line
	Text string   // exact inserted or deleted text, without the line terminator
}

// ErrHasMatch is returned by PlanIdentityEdits, together with the planned
// edits, when a file to be edited (or a file including it) contains a Match
// section. rossh does not evaluate Match, so it must not edit such files.
var ErrHasMatch = errors.New("config contains Match blocks; edits must be applied manually")

// defaultIndent is used for lines added to a block that has no directives.
const defaultIndent = "    "

// PlanIdentityEdits plans the additive ssh_config changes that let plain ssh
// find the new key after a key type change (design §5.4.1). oldPath and
// newPath are absolute key paths; rotated lists the aliases whose rotation
// succeeded.
//
//   - After every IdentityFile line that resolves to oldPath, a line naming
//     newPath is inserted with the same indentation.
//   - The old line is deleted only when every block holding it (a line in a
//     file Included from several places belongs to several blocks) is a Host
//     section, or a file included from one, without wildcard or negated
//     patterns, and every concrete alias those blocks apply to was rotated and
//     resolves the line to oldPath. Top-level and pattern blocks keep the old
//     line, since they may serve hosts the planner does not know.
//   - A rotated alias that never named oldPath explicitly gets the new line at
//     the end of its own Host block, or, when it has no block of its own that
//     serves only rotated aliases, a new "Host <alias>" block appended to the
//     root config.
//
// If any file to be edited, or a file that includes it, contains a Match
// section, the planned edits are returned together with ErrHasMatch.
func (c *Config) PlanIdentityEdits(oldPath, newPath string, rotated []string) ([]Edit, error) {
	oldPath, newPath = filepath.Clean(oldPath), filepath.Clean(newPath)
	if oldPath == newPath {
		return nil, nil
	}

	rotatedSet := map[string]bool{}
	for _, a := range rotated {
		rotatedSet[strings.ToLower(a)] = true
	}
	// Concrete aliases: those named on Host lines plus the rotated ones,
	// which may only match pattern blocks.
	var concrete []string
	seen := map[string]bool{}
	for _, a := range append(c.Hosts(), rotated...) {
		if k := strings.ToLower(a); a != "" && !seen[k] {
			seen[k] = true
			concrete = append(concrete, a)
		}
	}
	resolved := map[string]*HostConfig{}
	resolve := func(alias string) *HostConfig {
		if hc, ok := resolved[alias]; ok {
			return hc
		}
		hc := c.Resolve(alias)
		resolved[alias] = &hc
		return &hc
	}
	generic := &HostConfig{User: currentUser, Port: 22}

	newArg := formatPathArg(newPath)
	var edits []Edit
	covered := map[string]bool{} // aliases that receive the new line via an insert

	// One physical IdentityFile line can belong to several blocks, e.g. a
	// fragment Included from two Host sections. Gather what every block says
	// about it, then decide once per line.
	type lineKey struct {
		file string
		line int
	}
	type physical struct {
		d         Directive
		section   lineKey  // file and header line of the first block holding it
		applying  []string // concrete aliases served, across all its blocks
		names     bool     // resolves to oldPath for at least one context
		all       bool     // resolves to oldPath for every applying alias
		deletable bool     // every block holding it is a literal Host section
		hasNew    bool     // every block holding it already names newPath
	}
	var order []lineKey
	lines := map[lineKey]*physical{}
	for i := range c.Blocks {
		b := &c.Blocks[i]
		var applying []string
		if !b.IsMatch && !b.never {
			for _, a := range concrete {
				if b.applies(a) {
					applying = append(applying, a)
				}
			}
		}
		hasNew := blockNames(b, newPath, applying, resolve, generic)
		for _, d := range b.Directives {
			if d.Key != "identityfile" || len(d.Args) == 0 {
				continue
			}
			k := lineKey{d.File, d.Line}
			ph := lines[k]
			if ph == nil {
				ph = &physical{d: d, section: lineKey{b.File, b.Line}, all: true, deletable: true, hasNew: true}
				lines[k] = ph
				order = append(order, k)
			}
			ph.deletable = ph.deletable && literalSection(b)
			ph.hasNew = ph.hasNew && hasNew
			arg := d.Args[0]
			if len(applying) == 0 && filepath.Clean(expandPath(arg, generic)) == oldPath {
				ph.names = true
			}
			for _, a := range applying {
				if filepath.Clean(expandPath(arg, resolve(a))) == oldPath {
					ph.names = true
				} else {
					ph.all = false
				}
				if !containsFold(ph.applying, a) {
					ph.applying = append(ph.applying, a)
				}
			}
		}
	}

	insertedIn := map[lineKey]bool{} // sections that already get the new line
	for _, k := range order {
		ph := lines[k]
		if !ph.names {
			continue
		}
		if !insertedIn[ph.section] && !ph.hasNew {
			insertedIn[ph.section] = true
			edits = append(edits, Edit{File: ph.d.File, Line: ph.d.Line, Kind: EditInsertAfter, Text: indentOf(ph.d.Raw) + "IdentityFile " + newArg})
		}
		for _, a := range ph.applying {
			covered[strings.ToLower(a)] = true
		}
		if ph.deletable && ph.all && len(ph.applying) > 0 && allIn(ph.applying, rotatedSet) {
			edits = append(edits, Edit{File: ph.d.File, Line: ph.d.Line, Kind: EditDelete, Text: ph.d.Raw})
		}
	}

	rootLines := -1
	done := map[string]bool{}
	for _, alias := range rotated {
		key := strings.ToLower(alias)
		if alias == "" || done[key] || covered[key] {
			continue
		}
		done[key] = true
		hc := resolve(alias)
		if c.namesExplicitly(alias, hc, oldPath) || containsPath(hc.IdentityFiles, newPath) {
			continue
		}
		if e, ok := c.ownBlockInsert(alias, rotatedSet, newArg); ok {
			edits = append(edits, e)
			continue
		}
		if rootLines < 0 {
			n, err := countLines(c.Root)
			if err != nil {
				return nil, err
			}
			rootLines = n
		}
		edits = append(edits, Edit{
			File: c.Root, Line: rootLines, Kind: EditAppendBlock,
			Text: "Host " + formatArg(alias) + "\n" + defaultIndent + "IdentityFile " + newArg,
		})
	}

	edits = dedupEdits(edits)
	c.sortEdits(edits)

	affected := map[string]bool{}
	for _, e := range edits {
		affected[e.File] = true
	}
	if c.anyMatch(affected) {
		return edits, ErrHasMatch
	}
	return edits, nil
}

// blockNames reports whether the block already has an IdentityFile that
// resolves to path for the aliases it applies to.
func blockNames(b *Block, path string, applying []string, resolve func(string) *HostConfig, generic *HostConfig) bool {
	for _, d := range b.Directives {
		if d.Key != "identityfile" || len(d.Args) == 0 {
			continue
		}
		if len(applying) == 0 {
			if filepath.Clean(expandPath(d.Args[0], generic)) == path {
				return true
			}
			continue
		}
		all := true
		for _, a := range applying {
			if filepath.Clean(expandPath(d.Args[0], resolve(a))) != path {
				all = false
				break
			}
		}
		if all {
			return true
		}
	}
	return false
}

// literalSection reports whether a block applies only to hosts named
// literally: it is a Host section, or a file included from one, and neither
// its patterns nor those of the enclosing sections use wildcards or negation.
// Only such blocks may lose the old IdentityFile line; any other block can
// serve hosts the planner does not know about.
func literalSection(b *Block) bool {
	if b.IsMatch || b.never || (b.Patterns == nil && len(b.guards) == 0) {
		return false
	}
	lists := append([][]string{b.Patterns}, b.guards...)
	for _, l := range lists {
		for _, p := range l {
			if strings.ContainsAny(p, "*?!") {
				return false
			}
		}
	}
	return true
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// NamesIdentityFile reports whether an IdentityFile directive that applies to
// alias resolves to path, as opposed to alias relying on the default
// identities. path must be absolute and clean.
func (c *Config) NamesIdentityFile(alias, path string) bool {
	hc := c.Resolve(alias)
	return c.namesExplicitly(alias, &hc, filepath.Clean(path))
}

// namesExplicitly reports whether an IdentityFile directive that applies to
// alias resolves to path.
func (c *Config) namesExplicitly(alias string, hc *HostConfig, path string) bool {
	for i := range c.Blocks {
		b := &c.Blocks[i]
		if !b.applies(alias) {
			continue
		}
		for _, d := range b.Directives {
			if d.Key == "identityfile" && len(d.Args) > 0 && filepath.Clean(expandPath(d.Args[0], hc)) == path {
				return true
			}
		}
	}
	return false
}

// ownBlockInsert plans the insertion of the new IdentityFile line at the end
// of alias's own Host section. A section qualifies only if it names alias
// literally, contains no wildcard patterns, and every other host it names was
// rotated: adding an IdentityFile to a host that relies on the default
// identities would make OpenSSH stop trying them.
func (c *Config) ownBlockInsert(alias string, rotated map[string]bool, newArg string) (Edit, bool) {
	for i := range c.Blocks {
		b := &c.Blocks[i]
		if b.IsMatch || b.Patterns == nil || !b.applies(alias) || !ownedBy(b.Patterns, alias, rotated) {
			continue
		}
		// The section may be split into several blocks by Include lines;
		// its end is the last directive of any of them.
		anchor, indent := b.Line, defaultIndent
		for j := range c.Blocks {
			o := &c.Blocks[j]
			if o.File != b.File || o.Line != b.Line || o.Patterns == nil {
				continue
			}
			for _, d := range o.Directives {
				if d.Line >= anchor {
					anchor, indent = d.Line, indentOf(d.Raw)
				}
			}
		}
		return Edit{File: b.File, Line: anchor, Kind: EditInsertAfter, Text: indent + "IdentityFile " + newArg}, true
	}
	return Edit{}, false
}

// ownedBy reports whether a Host pattern list names alias literally and
// otherwise names only rotated hosts, with no wildcards. Negated patterns only
// narrow the list and are ignored.
func ownedBy(patterns []string, alias string, rotated map[string]bool) bool {
	named := false
	for _, p := range patterns {
		if strings.HasPrefix(p, "!") {
			continue
		}
		if strings.ContainsAny(p, "*?") {
			return false
		}
		if strings.EqualFold(p, alias) {
			named = true
		} else if !rotated[strings.ToLower(p)] {
			return false
		}
	}
	return named
}

// sortEdits orders edits by file (in load order), then line, then kind
// (insert, delete, append), keeping the planned order otherwise.
func (c *Config) sortEdits(edits []Edit) {
	fileIdx := map[string]int{}
	for i, f := range c.Files {
		fileIdx[f] = i
	}
	idx := func(f string) int {
		if i, ok := fileIdx[f]; ok {
			return i
		}
		return -1 // the root config when it does not exist yet
	}
	sort.SliceStable(edits, func(i, j int) bool {
		a, b := edits[i], edits[j]
		if fa, fb := idx(a.File), idx(b.File); fa != fb {
			return fa < fb
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return kindOrder(a.Kind) < kindOrder(b.Kind)
	})
}

func kindOrder(k EditKind) int {
	switch k {
	case EditInsertAfter:
		return 0
	case EditDelete:
		return 1
	default:
		return 2
	}
}

func dedupEdits(edits []Edit) []Edit {
	var out []Edit
	seen := map[Edit]bool{}
	for _, e := range edits {
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out
}

func allIn(aliases []string, set map[string]bool) bool {
	for _, a := range aliases {
		if !set[strings.ToLower(a)] {
			return false
		}
	}
	return true
}

func containsPath(paths []string, p string) bool {
	for _, x := range paths {
		if filepath.Clean(x) == p {
			return true
		}
	}
	return false
}

// indentOf returns the leading spaces and tabs of line.
func indentOf(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}

// formatPathArg renders path as an IdentityFile argument, using the ~ form
// when it is under the home directory.
func formatPathArg(path string) string {
	if home != "" {
		if rel, err := filepath.Rel(home, path); err == nil && rel != "." && rel != ".." &&
			!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return formatArg("~/" + strings.ReplaceAll(filepath.ToSlash(rel), "%", "%%"))
		}
	}
	return formatArg(strings.ReplaceAll(path, "%", "%%"))
}

// formatArg quotes s when splitArgs would otherwise not read it back as one
// argument with the same value.
func formatArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'#") && !strings.Contains(s, `\\`) &&
		!strings.Contains(s, `\"`) && !strings.Contains(s, `\'`) {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// countLines returns the number of lines in the file at path; a missing file
// has zero lines.
func countLines(path string) (int, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read ssh config %s: %w", path, err)
	}
	return len(splitLines(data).lines), nil
}

// fileLines is a file split into lines. Each line keeps a trailing "\r" if it
// had one, so joining reproduces the original bytes exactly.
type fileLines struct {
	lines []string
	final bool // the last line ended with "\n"
	crlf  bool // new lines get "\r\n" terminators
}

func splitLines(data []byte) fileLines {
	s := string(data)
	if s == "" {
		return fileLines{final: true}
	}
	f := fileLines{final: strings.HasSuffix(s, "\n")}
	if i := strings.IndexByte(s, '\n'); i > 0 && s[i-1] == '\r' {
		f.crlf = true
	}
	f.lines = strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	return f
}

func (f fileLines) bytes() []byte {
	if len(f.lines) == 0 {
		return nil
	}
	s := strings.Join(f.lines, "\n")
	if f.final {
		s += "\n"
	}
	return []byte(s)
}

// line renders text as a stored line in the file's line-ending style.
func (f fileLines) line(text string) string {
	if f.crlf {
		return text + "\r"
	}
	return text
}

func content(line string) string { return strings.TrimSuffix(line, "\r") }

// textLines splits an edit's Text into its lines.
func textLines(e Edit) []string {
	if e.Kind == EditAppendBlock {
		return strings.Split(e.Text, "\n")
	}
	return []string{e.Text}
}

// groupByFile groups edits by file, keeping the order of first appearance.
func groupByFile(edits []Edit) ([]string, map[string][]Edit) {
	var files []string
	by := map[string][]Edit{}
	for _, e := range edits {
		if _, ok := by[e.File]; !ok {
			files = append(files, e.File)
		}
		by[e.File] = append(by[e.File], e)
	}
	return files, by
}

// fileState is a config file to rewrite.
type fileState struct {
	path    string      // path as given in the edits
	target  string      // path after following symlinks
	exists  bool        // the file existed before
	mode    fs.FileMode // permission bits to keep
	orig    []byte
	updated []byte
}

// readTarget reads path, following symlinks so the link itself survives.
func readTarget(path string, allowMissing bool) (*fileState, error) {
	st := &fileState{path: path, target: path, mode: 0o600}
	if t, err := filepath.EvalSymlinks(path); err == nil {
		st.target = t
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("resolve %s: %w", path, err)
	}
	info, err := os.Stat(st.target)
	if errors.Is(err, fs.ErrNotExist) && allowMissing {
		return st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	st.exists = true
	st.mode = info.Mode().Perm()
	if st.orig, err = os.ReadFile(st.target); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return st, nil
}

// ApplyEdits applies edits planned by PlanIdentityEdits. Every file is checked
// before anything is written: a delete must find exactly its Text at its line
// and every anchor must exist. Each existing file is then backed up as
// "<file>.rossh-<ts>" (mode 0600, never overwriting an existing backup) and
// rewritten atomically with its mode kept. A missing file is created (mode
// 0600) only for append edits and has no backup. The returned map gives the
// backup path of each backed-up file.
//
// If a write fails, the files already rewritten are restored and the backups
// removed. If a restore fails too, the error is a *PartialApplyError and the
// returned map lists the files that still hold the edits, with their backups.
func ApplyEdits(edits []Edit, ts string) (map[string]string, error) {
	files, byFile := groupByFile(edits)
	var states []*fileState
	for _, path := range files {
		fe := byFile[path]
		onlyAppend := true
		for _, e := range fe {
			if e.Kind != EditAppendBlock {
				onlyAppend = false
			}
		}
		st, err := readTarget(path, onlyAppend)
		if err != nil {
			return nil, err
		}
		if st.updated, err = applyToFile(splitLines(st.orig), fe); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		states = append(states, st)
	}

	backups := map[string]string{}
	for _, st := range states {
		if !st.exists {
			continue
		}
		b := st.path + ".rossh-" + ts
		if err := writeNew(b, st.orig); err != nil {
			removeAll(backups)
			return nil, fmt.Errorf("back up %s: %w", st.path, err)
		}
		backups[st.path] = b
	}

	for i, st := range states {
		var err error
		if st.exists {
			err = writeFile(st.target, st.updated, st.mode)
		} else {
			if err = os.MkdirAll(filepath.Dir(st.target), 0o700); err == nil {
				err = writeFile(st.target, st.updated, 0o600)
			}
		}
		if err != nil {
			return rollback(states[:i], backups, fmt.Errorf("write %s: %w", st.path, err))
		}
	}
	return backups, nil
}

// rollback restores the files in done after a failed apply. The write that
// failed was atomic, so that file and the ones after it are unchanged and
// their backups are removed. A file's backup is removed only once its restore
// succeeded. If any restore fails, the returned map and *PartialApplyError
// name the files that still hold the edits and their backups.
func rollback(done []*fileState, backups map[string]string, cause error) (map[string]string, error) {
	unrestored := map[string]string{}
	var msgs []string
	for _, st := range done {
		var err error
		if st.exists {
			err = writeFile(st.target, st.orig, st.mode)
		} else if err = os.Remove(st.target); errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
		if err != nil {
			if b, ok := backups[st.path]; ok {
				unrestored[st.path] = b
				msgs = append(msgs, fmt.Sprintf("%s still has the edits (backup at %s): %v", st.path, b, err))
			} else {
				unrestored[st.path] = ""
				msgs = append(msgs, fmt.Sprintf("%s was created and could not be removed: %v", st.path, err))
			}
			delete(backups, st.path)
		}
	}
	removeAll(backups)
	if len(unrestored) == 0 {
		return nil, cause
	}
	err := fmt.Errorf("%w; restoring the files already changed failed: %s", cause, strings.Join(msgs, "; "))
	return unrestored, &PartialApplyError{Err: err, Unrestored: unrestored}
}

func removeAll(backups map[string]string) {
	for _, b := range backups {
		_ = os.Remove(b)
	}
}

// applyToFile applies one file's edits in a single pass over the original
// line numbers, so the anchors of later edits are not shifted by earlier ones.
func applyToFile(f fileLines, edits []Edit) ([]byte, error) {
	n := len(f.lines)
	deleted := map[int]bool{}
	inserts := map[int][]string{}
	var appends []string
	for _, e := range edits {
		switch e.Kind {
		case EditDelete:
			if e.Line < 1 || e.Line > n || content(f.lines[e.Line-1]) != e.Text {
				return nil, fmt.Errorf("line %d no longer reads %q; the file changed since the edits were planned", e.Line, e.Text)
			}
			deleted[e.Line] = true
		case EditInsertAfter:
			if e.Line < 0 || e.Line > n {
				return nil, fmt.Errorf("line %d is past the end of the file", e.Line)
			}
			if strings.ContainsAny(e.Text, "\r\n") {
				return nil, fmt.Errorf("inserted text for line %d contains a line break", e.Line)
			}
			inserts[e.Line] = append(inserts[e.Line], f.line(e.Text))
		case EditAppendBlock:
			if strings.Contains(e.Text, "\r") {
				return nil, errors.New("appended block contains a carriage return")
			}
			for _, t := range textLines(e) {
				appends = append(appends, f.line(t))
			}
		default:
			return nil, fmt.Errorf("unknown edit kind %q", e.Kind)
		}
	}
	out := fileLines{final: f.final, crlf: f.crlf}
	out.lines = append(out.lines, inserts[0]...)
	for i := 1; i <= n; i++ {
		if !deleted[i] {
			out.lines = append(out.lines, f.lines[i-1])
		}
		out.lines = append(out.lines, inserts[i]...)
	}
	out.lines = append(out.lines, appends...)
	return out.bytes(), nil
}

// RevertEdits undoes edits applied by ApplyEdits: inserted lines and appended
// blocks are removed and deleted lines are put back, leaving every other line
// untouched. Lines are found by their Text, nearest to where ApplyEdits put
// them, so lines added or removed elsewhere since then do not matter. Inserted
// lines that are no longer present are skipped.
func RevertEdits(edits []Edit) error {
	files, byFile := groupByFile(edits)
	for _, path := range files {
		st, err := readTarget(path, false)
		if err != nil {
			return err
		}
		updated := revertFile(splitLines(st.orig), byFile[path])
		if string(updated) == string(st.orig) {
			continue
		}
		if err := writeFile(st.target, updated, st.mode); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}

// added is a run of lines that ApplyEdits added.
type added struct {
	edit     Edit
	text     []string
	expected int // 0-based index ApplyEdits put the first line at
	found    int // 0-based index in the current file, or -1
}

func revertFile(f fileLines, edits []Edit) []byte {
	// Where each added run landed when the edits were applied.
	var runs []*added
	var deletes []Edit
	for _, e := range edits {
		if e.Kind == EditDelete {
			deletes = append(deletes, e)
		}
	}
	// Deleted lines that go back to the same position keep their order.
	sort.SliceStable(deletes, func(i, j int) bool { return deletes[i].Line < deletes[j].Line })
	precedingAt := func(line int) int { // original lines up to line, minus deletes
		n := line
		for _, d := range deletes {
			if d.Line <= line {
				n--
			}
		}
		return n
	}
	for _, e := range edits {
		if e.Kind != EditDelete {
			runs = append(runs, &added{edit: e, text: textLines(e), found: -1})
		}
	}
	// A run follows the surviving original lines up to its anchor, the runs
	// at earlier anchors, and the runs before it at the same anchor (inserts
	// before appends, then in edit order).
	for i, r := range runs {
		r.expected = precedingAt(r.edit.Line)
		for j, p := range runs {
			pk, rk := kindOrder(p.edit.Kind), kindOrder(r.edit.Kind)
			if p.edit.Line < r.edit.Line || (p.edit.Line == r.edit.Line && (pk < rk || (pk == rk && j < i))) {
				r.expected += len(p.text)
			}
		}
	}

	claimed := map[int]bool{}
	for _, r := range runs {
		best := -1
		for i := 0; i+len(r.text) <= len(f.lines); i++ {
			if !runMatches(f.lines, i, r.text, claimed) {
				continue
			}
			if best < 0 || abs(i-r.expected) < abs(best-r.expected) {
				best = i
			}
		}
		if best >= 0 {
			r.found = best
			for k := range r.text {
				claimed[best+k] = true
			}
		}
	}

	// Deleted lines go back before the line that followed them: right
	// before the first run inserted at the same anchor if there is one,
	// otherwise at the expected position shifted like the nearest run found.
	reinsert := map[int][]string{}
	for _, d := range deletes {
		pos := -1
		for _, r := range runs {
			if r.found >= 0 && r.edit.Line == d.Line && r.edit.Kind == EditInsertAfter {
				if pos < 0 || r.found < pos {
					pos = r.found
				}
			}
		}
		if pos < 0 {
			expected := precedingAt(d.Line-1) + addedUpTo(runs, d.Line-1)
			shift, dist := 0, -1
			for _, r := range runs {
				if r.found < 0 {
					continue
				}
				if k := abs(r.edit.Line - d.Line); dist < 0 || k < dist {
					shift, dist = r.found-r.expected, k
				}
			}
			pos = expected + shift
		}
		if pos < 0 {
			pos = 0
		}
		if pos > len(f.lines) {
			pos = len(f.lines)
		}
		reinsert[pos] = append(reinsert[pos], f.line(d.Text))
	}

	out := fileLines{final: f.final, crlf: f.crlf}
	for i := 0; i <= len(f.lines); i++ {
		out.lines = append(out.lines, reinsert[i]...)
		if i < len(f.lines) && !claimed[i] {
			out.lines = append(out.lines, f.lines[i])
		}
	}
	return out.bytes()
}

// addedUpTo counts the lines added by runs anchored at or before line.
func addedUpTo(runs []*added, line int) int {
	n := 0
	for _, r := range runs {
		if r.edit.Line <= line && r.edit.Kind == EditInsertAfter {
			n += len(r.text)
		}
	}
	return n
}

func runMatches(lines []string, at int, text []string, claimed map[int]bool) bool {
	for k, t := range text {
		if claimed[at+k] || content(lines[at+k]) != t {
			return false
		}
	}
	return true
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// writeNew creates path with data and mode 0600, failing if it exists.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

// writeAtomic replaces path with data through a temporary file in the same
// directory, giving it mode.
func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".rossh-tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

// ManualInstructions describes edits in plain language, for the user to make
// by hand when PlanIdentityEdits returned ErrHasMatch.
func ManualInstructions(edits []Edit) string {
	var b strings.Builder
	for _, e := range edits {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		switch e.Kind {
		case EditInsertAfter:
			if e.Line == 0 {
				fmt.Fprintf(&b, "In %s, add at the top of the file:\n", e.File)
			} else {
				fmt.Fprintf(&b, "In %s, add after line %d:\n", e.File, e.Line)
			}
			b.WriteString(e.Text + "\n")
		case EditDelete:
			fmt.Fprintf(&b, "In %s, line %d can be removed (optional; it names the old key):\n", e.File, e.Line)
			b.WriteString(e.Text + "\n")
		case EditAppendBlock:
			fmt.Fprintf(&b, "At the end of %s, add:\n", e.File)
			b.WriteString(e.Text + "\n")
		}
	}
	return b.String()
}

// writeFile writes config files; tests replace it to inject failures.
var writeFile = writeAtomic

// PartialApplyError reports an ApplyEdits failure after which some files
// could not be restored. Unrestored maps each such file, which still holds
// the edits, to its backup ("" for a file that ApplyEdits created).
type PartialApplyError struct {
	Err        error
	Unrestored map[string]string
}

func (e *PartialApplyError) Error() string { return e.Err.Error() }
func (e *PartialApplyError) Unwrap() error { return e.Err }
