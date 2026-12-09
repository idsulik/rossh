package authkeys

import (
	"bytes"
	"strings"
	"time"
)

// Append returns data with raws added as new lines at the end, in order.
// Every existing byte is kept: a final line without a line ending gets the
// file's line ending (File.EOL) in front of the first new line, and the
// last new line ends with a line ending only if the file's last line did
// (a new or empty file gets one). Each raw must be a single line; Append
// panics if one contains '\n'.
func Append(data []byte, raws []string) []byte {
	f := Parse(data)
	for _, raw := range raws {
		f.InsertAfter(-1, raw)
	}
	return f.Bytes()
}

// NoFinalEOL reports whether data is a non-empty file whose last line has
// no line ending: the state StripAppended needs to undo Append exactly.
func NoFinalEOL(data []byte) bool {
	return len(data) > 0 && !Parse(data).TrailingEOL
}

// StripAppended undoes Append: if data is exactly Append(base, raws) for
// some base, it returns that base. noFinalEOL is NoFinalEOL(base), recorded
// before the append, since it cannot be told from data. ok is false when
// data does not end with raws as its last lines, or anything else differs
// from what Append would have produced.
func StripAppended(data []byte, raws []string, noFinalEOL bool) (base []byte, ok bool) {
	if len(raws) == 0 {
		return nil, false
	}
	f := Parse(data)
	n, k := len(f.Lines), len(raws)
	if n < k {
		return nil, false
	}
	for i, raw := range raws {
		if f.Lines[n-k+i].Raw != raw {
			return nil, false
		}
	}
	f.Lines = f.Lines[:n-k]
	f.TrailingEOL = len(f.Lines) > 0 && !noFinalEOL
	base = f.Bytes()
	if base == nil {
		base = []byte{}
	}
	if !bytes.Equal(Append(base, raws), data) {
		return nil, false
	}
	return base, true
}

// CountRaw returns how many lines of f are exactly raw.
func (f *File) CountRaw(raw string) int {
	n := 0
	for _, l := range f.Lines {
		if l.Raw == raw {
			n++
		}
	}
	return n
}

// RemoveAt removes the lines at the given indices and returns them in file
// order. Other lines keep their exact bytes, including their line endings.
// Indices outside the file are ignored.
func (f *File) RemoveAt(idx []int) []Line {
	drop := map[int]bool{}
	for _, i := range idx {
		if i >= 0 && i < len(f.Lines) {
			drop[i] = true
		}
	}
	if len(drop) == 0 {
		return nil
	}
	var removed []Line
	kept := f.Lines[:0:0]
	for i, l := range f.Lines {
		if drop[i] {
			removed = append(removed, l)
		} else {
			kept = append(kept, l)
		}
	}
	// As in RemoveFingerprint: a new last line keeps the terminator it had.
	if !f.TrailingEOL && len(kept) > 0 && kept[len(kept)-1].eol != "" {
		f.TrailingEOL = true
	}
	f.Lines = kept
	return removed
}

// OptionValue returns the value of the option name (matched without regard
// to case) in an options field such as `from="10.0.0.0/8",no-pty`, without
// its quotes and with escaped quotes unescaped. ok is false if the option
// is absent or has no value.
func OptionValue(options, name string) (value string, ok bool) {
	for _, opt := range splitOptions(options) {
		k, v, hasValue := strings.Cut(opt, "=")
		if !hasValue || !strings.EqualFold(k, name) {
			continue
		}
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = strings.ReplaceAll(v[1:len(v)-1], `\"`, `"`)
		}
		return v, true
	}
	return "", false
}

// splitOptions splits an options field at the commas outside double
// quotes, with the quoting rule of optionsEnd.
func splitOptions(s string) []string {
	var out []string
	inQuote, start := false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' && (i == 0 || s[i-1] != '\\'):
			inQuote = !inQuote
		case c == ',' && !inQuote:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// ExpiryTime returns when a key line with the given options expires, from
// its expiry-time option (YYYYMMDD, YYYYMMDDHHMM or YYYYMMDDHHMMSS, in loc,
// or in UTC with a trailing "Z", as sshd reads it). ok is false if there is
// no valid expiry-time option.
func ExpiryTime(options string, loc *time.Location) (t time.Time, ok bool) {
	v, found := OptionValue(options, "expiry-time")
	if !found {
		return time.Time{}, false
	}
	if loc == nil {
		loc = time.Local
	}
	if strings.HasSuffix(v, "Z") || strings.HasSuffix(v, "z") {
		v, loc = v[:len(v)-1], time.UTC
	}
	var layout string
	switch len(v) {
	case 8:
		layout = "20060102"
	case 12:
		layout = "200601021504"
	case 14:
		layout = "20060102150405"
	default:
		return time.Time{}, false
	}
	t, err := time.ParseInLocation(layout, v, loc)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
