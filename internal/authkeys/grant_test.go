package authkeys

import (
	"testing"
	"time"
)

func TestAppendAndStripAppendedRoundTrip(t *testing.T) {
	const k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMBPyhj1EPg0j85JnReLtP5xoOt1jZuNvlk0KbMH9gnt a@b"
	const k2 = `expiry-time="20270131" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+rURAHhd7sQWfxOIpbQ8TQV7saHNa1JCzFG4VAVPdF bob`
	add := []string{k2, "# not a key, still a line"}
	for name, tc := range map[string]struct{ base, want string }{
		"empty":           {"", k2 + "\n# not a key, still a line\n"},
		"lf":              {k1 + "\n", k1 + "\n" + k2 + "\n# not a key, still a line\n"},
		"crlf":            {k1 + "\r\n# c\r\n", k1 + "\r\n# c\r\n" + k2 + "\r\n# not a key, still a line\r\n"},
		"no final eol":    {k1, k1 + "\n" + k2 + "\n# not a key, still a line"},
		"crlf no final":   {"# c\r\n" + k1, "# c\r\n" + k1 + "\r\n" + k2 + "\r\n# not a key, still a line"},
		"mixed endings":   {"# c\r\n" + k1 + "\n\n", "# c\r\n" + k1 + "\n\n" + k2 + "\r\n# not a key, still a line\r\n"},
		"only a newline":  {"\n", "\n" + k2 + "\n# not a key, still a line\n"},
		"trailing blanks": {k1 + "\n\n\n", k1 + "\n\n\n" + k2 + "\n# not a key, still a line\n"},
	} {
		got := string(Append([]byte(tc.base), add))
		if got != tc.want {
			t.Errorf("%s: Append =\n%q\nwant\n%q", name, got, tc.want)
			continue
		}
		base, ok := StripAppended([]byte(got), add, NoFinalEOL([]byte(tc.base)))
		if !ok || string(base) != tc.base {
			t.Errorf("%s: StripAppended = %q, %v; want %q", name, base, ok, tc.base)
		}
	}
	// Not the last lines, other lines after them, or a changed line: no.
	data := Append([]byte(k1+"\n"), add)
	for name, bad := range map[string][]byte{
		"more after": append(append([]byte{}, data...), []byte("x\n")...),
		"changed":    []byte(k1 + "\n" + k2 + " changed\n# not a key, still a line\n"),
		"one only":   []byte(k1 + "\n" + k2 + "\n"),
	} {
		if _, ok := StripAppended(bad, add, false); ok {
			t.Errorf("%s: stripped", name)
		}
	}
	if _, ok := StripAppended(data, nil, false); ok {
		t.Error("nothing to strip: stripped")
	}
}

func TestRemoveAtKeepsOtherBytes(t *testing.T) {
	f := Parse([]byte("a\r\nb\nc"))
	f.RemoveAt([]int{2})
	if got := string(f.Bytes()); got != "a\r\nb\n" {
		t.Errorf("remove last: %q", got)
	}
	f = Parse([]byte("a\r\nb\nc\n"))
	f.RemoveAt([]int{0, 7})
	if got := string(f.Bytes()); got != "b\nc\n" {
		t.Errorf("remove first: %q", got)
	}
}

func TestOptionValueAndExpiryTime(t *testing.T) {
	opts := `from="10.0.0.1,10.0.0.2",command="echo \"a,b\"",Expiry-Time="20270131",no-pty`
	if v, ok := OptionValue(opts, "from"); !ok || v != "10.0.0.1,10.0.0.2" {
		t.Errorf("from = %q %v", v, ok)
	}
	if v, ok := OptionValue(opts, "command"); !ok || v != `echo "a,b"` {
		t.Errorf("command = %q %v", v, ok)
	}
	if _, ok := OptionValue(opts, "no-pty"); ok {
		t.Error("no-pty has a value")
	}
	if _, ok := OptionValue("", "from"); ok {
		t.Error("empty options")
	}
	loc := time.FixedZone("X", 3600)
	for in, want := range map[string]time.Time{
		`expiry-time="20270131"`:         time.Date(2027, 1, 31, 0, 0, 0, 0, loc),
		`expiry-time="202701311230"`:     time.Date(2027, 1, 31, 12, 30, 0, 0, loc),
		`expiry-time="20270131123045"`:   time.Date(2027, 1, 31, 12, 30, 45, 0, loc),
		`no-pty,expiry-time="20270131Z"`: time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC),
	} {
		got, ok := ExpiryTime(in, loc)
		if !ok || !got.Equal(want) {
			t.Errorf("ExpiryTime(%s) = %v %v, want %v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "no-pty", `expiry-time="2027"`, `expiry-time="20271331"`, `expiry-time=""`} {
		if _, ok := ExpiryTime(bad, loc); ok {
			t.Errorf("ExpiryTime(%s) ok", bad)
		}
	}
}
