package syslogrelay

import (
	"testing"
	"time"
)

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`<134>1 2026-08-14T10:11:12.345Z host app 42 msgid [meta sequenceId="7"] hello world`,
		`<13>1 - - - - - - body`,
		`<134>1 - h a 1 - [x k="a\]b" j="c d"] tail`,
		`<134>1 - h a 1 - [a x="1"][b y="2"] tail`,
		"<134>1 - h a 1 - - \xef\xbb\xbfutf8 body",
		"<34>Aug 14 10:11:12 myhost myapp[99]: something failed",
		"<34>Aug  4 10:11:12 myhost myapp: no pid here",
		"<134>1 - h a 1 - - body\n",
		`<134>1 - h a 1 - [x k="v"`,
		"<999>1 - - - - - - x",
		"<0>1 - - - - - - \xef\xbb\xbf\xef\xbb\xbf",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		m, err := Parse(line)
		if err != nil || m.Version == 0 {
			return
		}
		got, err := Parse(m.Marshal())
		if err != nil {
			t.Fatalf("Parse(Marshal(%+v)): %v", m, err)
		}
		want := m
		want.Version = 1
		want.Timestamp = m.Timestamp.Truncate(time.Microsecond)
		if !got.Timestamp.Equal(want.Timestamp) {
			t.Fatalf("timestamp: got %v, want %v", got.Timestamp, want.Timestamp)
		}
		got.Timestamp, want.Timestamp = time.Time{}, time.Time{}
		if got != want {
			t.Fatalf("round-trip:\n got %+v\nwant %+v", got, want)
		}
	})
}
