package authkeys

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// IndexOf returns the indices of every key line whose fingerprint is
// fingerprint, in file order.
func (f *File) IndexOf(fingerprint string) []int {
	if fingerprint == "" {
		return nil
	}
	var idx []int
	for i, l := range f.Lines {
		if l.IsKey && l.Fingerprint == fingerprint {
			idx = append(idx, i)
		}
	}
	return idx
}

// InsertAfter inserts raw as a new line after line idx. idx == -1 (or any
// index outside the file) appends. The new line uses f.EOL. raw must be a
// single line; InsertAfter panics if it contains '\n'.
func (f *File) InsertAfter(idx int, raw string) {
	pos := idx + 1
	if idx < 0 || pos > len(f.Lines) {
		pos = len(f.Lines)
	}
	f.insertAt(pos, []string{raw})
}

// RemoveFingerprint removes every key line whose fingerprint is fp and returns
// the removed lines in file order. Other lines keep their exact bytes,
// including their line endings.
func (f *File) RemoveFingerprint(fp string) []Line {
	if fp == "" {
		return nil
	}
	var removed []Line
	kept := f.Lines[:0:0]
	for _, l := range f.Lines {
		if l.IsKey && l.Fingerprint == fp {
			removed = append(removed, l)
		} else {
			kept = append(kept, l)
		}
	}
	if len(removed) == 0 {
		return nil
	}
	// If the old last line (which had no terminator) was removed, the new last
	// line keeps the terminator it had in the middle of the file.
	if !f.TrailingEOL && len(kept) > 0 && kept[len(kept)-1].eol != "" {
		f.TrailingEOL = true
	}
	f.Lines = kept
	return removed
}

// Reinsert inserts all raws consecutively at index idx, clamped to
// [0, len(f.Lines)]. It does nothing if the file already contains a key line
// with the fingerprint of any of the raws, so restoring the same lines twice
// is harmless. Each raw must be a single line; Reinsert panics if one
// contains '\n'.
func (f *File) Reinsert(raws []string, idx int) {
	for _, raw := range raws {
		checkSingleLine(raw)
	}
	for _, raw := range raws {
		if l := parseLine(raw); l.IsKey && len(f.IndexOf(l.Fingerprint)) > 0 {
			return
		}
	}
	f.insertAt(min(max(idx, 0), len(f.Lines)), raws)
}

// ReinsertAt puts back lines removed from scattered positions: raws[i] is
// inserted at idx[i], its index in the file it was removed from. The lines
// are inserted in ascending order of idx, so a file that did not change
// since the removal gets every line back at its original position. Each
// index is clamped to the file as it is at that point. Like Reinsert, it
// does nothing if the file already contains a key line with the fingerprint
// of any of the raws. It panics if len(idx) != len(raws) or a raw contains
// '\n'.
func (f *File) ReinsertAt(raws []string, idx []int) {
	if len(idx) != len(raws) {
		panic("authkeys: ReinsertAt needs one index per line")
	}
	for _, raw := range raws {
		checkSingleLine(raw)
	}
	for _, raw := range raws {
		if l := parseLine(raw); l.IsKey && len(f.IndexOf(l.Fingerprint)) > 0 {
			return
		}
	}
	order := make([]int, len(raws))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return idx[a] - idx[b] })
	for _, i := range order {
		f.insertAt(min(max(idx[i], 0), len(f.Lines)), raws[i:i+1])
	}
}

func (f *File) insertAt(pos int, raws []string) {
	lines := make([]Line, len(raws))
	for i, raw := range raws {
		checkSingleLine(raw)
		lines[i] = parseLine(raw)
	}
	if len(f.Lines) == 0 {
		// A new file gets a final line ending.
		f.TrailingEOL = true
	}
	f.Lines = slices.Insert(f.Lines, pos, lines...)
}

// checkSingleLine rejects raws that would split into several lines. Like
// sshd and Parse, only '\n' separates lines; a stray '\r' is line content (a
// parsed Raw may legitimately end in one) and is preserved as is.
func checkSingleLine(raw string) {
	if strings.Contains(raw, "\n") {
		panic("authkeys: line must not contain a newline")
	}
}

// FormatLine renders an authorized_keys line: "[options ]<type> <base64>[ comment]".
func FormatLine(options string, pub ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if options != "" {
		line = options + " " + line
	}
	if comment != "" {
		line += " " + comment
	}
	return line
}

var rosshSuffix = regexp.MustCompile(`(^|[ \t]+)rossh \d{4}-\d{2}-\d{2}$`)

// NextComment returns the comment for a rotated key: oldComment without any
// previous " rossh YYYY-MM-DD" suffix, followed by " rossh <date>" where date
// is now in UTC. An empty base comment yields just "rossh <date>".
func NextComment(oldComment string, now time.Time) string {
	base := rosshSuffix.ReplaceAllString(oldComment, "")
	tag := "rossh " + now.UTC().Format("2006-01-02")
	if base == "" {
		return tag
	}
	return base + " " + tag
}
