// Package authkeys parses and edits OpenSSH authorized_keys files without
// disturbing anything it was not asked to change.
//
// Parse keeps the exact bytes of every line, so Bytes on an unmodified File
// reproduces the input byte for byte, including CRLF or mixed line endings,
// blank lines, comments, invalid lines and a missing final line ending.
// Editing operations only add or remove whole lines; untouched lines are never
// re-serialized.
package authkeys

import (
	"bytes"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Line is one line of an authorized_keys file.
type Line struct {
	Raw         string        // exact bytes of the line without its EOL
	IsKey       bool          // the line holds a public key sshd would accept
	Options     string        // "" if none, exact text e.g. `from="10.0.0.0/8",no-pty`
	Key         ssh.PublicKey // nil if !IsKey
	Comment     string        // trailing comment with surrounding whitespace trimmed
	Fingerprint string        // ssh.FingerprintSHA256 of Key; "" if !IsKey

	// eol is the terminator the line had when parsed ("\n" or "\r\n"). It is
	// empty for lines added by an edit and for a final line that had none; such
	// lines use File.EOL when a terminator is needed.
	eol string
}

// File is a parsed authorized_keys file.
type File struct {
	Lines []Line
	// EOL is the line ending used for new lines: "\r\n" if the first line
	// ending in the input is CRLF, otherwise "\n".
	EOL string
	// TrailingEOL reports whether the last line ends with a line ending.
	TrailingEOL bool
}

// Parse splits data into lines and parses each one. It never fails: lines that
// are not valid keys are kept verbatim with IsKey false.
func Parse(data []byte) *File {
	f := &File{EOL: "\n"}
	if i := bytes.IndexByte(data, '\n'); i > 0 && data[i-1] == '\r' {
		f.EOL = "\r\n"
	}
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			// Final line without a terminator.
			f.Lines = append(f.Lines, parseLine(string(data)))
			return f
		}
		raw, eol := data[:i], "\n"
		if len(raw) > 0 && raw[len(raw)-1] == '\r' {
			raw, eol = raw[:len(raw)-1], "\r\n"
		}
		l := parseLine(string(raw))
		l.eol = eol
		f.Lines = append(f.Lines, l)
		data = data[i+1:]
	}
	f.TrailingEOL = len(f.Lines) > 0
	return f
}

// Bytes serializes the file. Lines are written from Raw unchanged.
func (f *File) Bytes() []byte {
	var b bytes.Buffer
	for i, l := range f.Lines {
		b.WriteString(l.Raw)
		if i < len(f.Lines)-1 || f.TrailingEOL {
			b.WriteString(f.terminator(l))
		}
	}
	return b.Bytes()
}

func (f *File) terminator(l Line) string {
	if l.eol != "" {
		return l.eol
	}
	return f.EOL
}

// parseLine parses a single line (without its EOL). Detection of the key and
// its options is delegated to ssh.ParseAuthorizedKey, which mirrors sshd: the
// line is either "<type> <base64> [comment]" or a single options field
// followed by that. Options are then re-extracted from the raw text so they
// keep their exact original form.
func parseLine(raw string) Line {
	l := Line{Raw: raw}
	content := strings.TrimLeft(raw, " \t")
	if content == "" || content[0] == '#' {
		return l
	}
	key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(content))
	if err != nil {
		return l
	}
	l.IsKey = true
	l.Key = key
	l.Comment = comment
	l.Fingerprint = ssh.FingerprintSHA256(key)
	if len(options) > 0 {
		l.Options = content[:optionsEnd(content)]
	}
	return l
}

// optionsEnd returns the index of the first space or tab outside double
// quotes, using the same quoting rule as ssh.ParseAuthorizedKey: a quote
// preceded by a backslash does not toggle quoting.
func optionsEnd(s string) int {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case !inQuote && (c == ' ' || c == '\t'):
			return i
		case c == '"' && (i == 0 || s[i-1] != '\\'):
			inQuote = !inQuote
		}
	}
	return len(s)
}
