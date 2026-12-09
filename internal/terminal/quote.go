package terminal

import (
	"errors"
	"strings"
)

// ShellQuote quotes s for a POSIX shell: unchanged when it holds only
// characters no shell treats specially, otherwise in single quotes, with
// each single quote written as '\”.
func ShellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./_-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ShellJoin quotes each argument with ShellQuote and joins them with
// spaces, giving a command line a POSIX shell splits back into argv.
func ShellJoin(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = ShellQuote(a)
	}
	return strings.Join(q, " ")
}

// WindowsQuote quotes s for the Microsoft C runtime's command line parsing,
// exactly as syscall.EscapeArg does on Windows: unchanged unless it is empty
// or holds a space, tab, double quote or backslash; a quote is escaped with
// a backslash (doubling the backslashes before it), and the whole argument
// is put in double quotes when it holds a space or tab.
func WindowsQuote(s string) string {
	if s == "" {
		return `""`
	}
	hasSpace := strings.ContainsAny(s, " \t")
	if !strings.ContainsAny(s, `"\`) {
		if hasSpace {
			return `"` + s + `"`
		}
		return s
	}
	var b strings.Builder
	if hasSpace {
		b.WriteByte('"')
	}
	slashes := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes+1))
			slashes = 0
		default:
			slashes = 0
		}
		b.WriteByte(c)
	}
	if hasSpace {
		b.WriteString(strings.Repeat(`\`, slashes))
		b.WriteByte('"')
	}
	return b.String()
}

// WindowsJoin quotes each argument with WindowsQuote and joins them.
func WindowsJoin(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		q[i] = WindowsQuote(a)
	}
	return strings.Join(q, " ")
}

// AppleScriptString renders s as an AppleScript string literal.
func AppleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

// word is one word of a command template.
type word struct {
	text string
	// quoted reports whether any part of the word was quoted.
	quoted bool
}

// splitWords splits a command template into words. With posix, it follows
// POSIX shell quoting: single quotes keep everything literal, double quotes
// group and allow \" \\ \$ and \` escapes, and a backslash outside quotes
// escapes the next character. Without posix (Windows), only double quotes
// group and backslashes are literal, so paths like C:\Tools\wt.exe survive.
// Nothing is expanded: no variables, globs or command substitution.
func splitWords(s string, posix bool) ([]word, error) {
	var words []word
	var cur strings.Builder
	inWord, quoted := false, false
	const (
		none = iota
		single
		double
	)
	quote := none
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch quote {
		case single:
			if c == '\'' {
				quote = none
			} else {
				cur.WriteByte(c)
			}
			continue
		case double:
			switch {
			case c == '"':
				quote = none
			case posix && c == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0:
				i++
				cur.WriteByte(s[i])
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch {
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, word{text: cur.String(), quoted: quoted})
				cur.Reset()
				inWord, quoted = false, false
			}
		case c == '"':
			quote, inWord, quoted = double, true, true
		case posix && c == '\'':
			quote, inWord, quoted = single, true, true
		case posix && c == '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			}
			inWord, quoted = true, true
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if quote != none {
		return nil, errors.New("the terminal command has an unclosed quote")
	}
	if inWord {
		words = append(words, word{text: cur.String(), quoted: quoted})
	}
	return words, nil
}
