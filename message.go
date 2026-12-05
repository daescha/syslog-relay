// Package syslogrelay sends, receives, parses and writes syslog messages in RFC 5424 and RFC 3164 form.
package syslogrelay

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Severity values, from most to least urgent, as RFC 5424 numbers them.
const (
	SeverityEmergency = 0
	SeverityAlert     = 1
	SeverityCritical  = 2
	SeverityError     = 3
	SeverityWarning   = 4
	SeverityNotice    = 5
	SeverityInfo      = 6
	SeverityDebug     = 7
)

// Facility values, shifted left by three so a facility ORed with a severity gives the priority.
const (
	FacilityKernel   = 0 << 3
	FacilityUser     = 1 << 3
	FacilityDaemon   = 3 << 3
	FacilitySecurity = 4 << 3
	FacilityAuthPriv = 10 << 3
	FacilityAudit    = 13 << 3
	FacilityLocal0   = 16 << 3
	FacilityLocal1   = 17 << 3
	FacilityLocal2   = 18 << 3
	FacilityLocal3   = 19 << 3
	FacilityLocal4   = 20 << 3
	FacilityLocal5   = 21 << 3
	FacilityLocal6   = 22 << 3
	FacilityLocal7   = 23 << 3
)

// Timestamp layouts that Marshal writes, with millisecond and microsecond precision.
const (
	TimeFormat      = "2006-01-02T15:04:05.000Z07:00"
	TimeFormatMicro = "2006-01-02T15:04:05.000000Z07:00"
)

var now = time.Now

const (
	nilValue    = "-"
	maxPriority = 191
	bom         = "\xef\xbb\xbf"
)

// Message is one syslog message; Data holds the structured data as raw text.
type Message struct {
	Priority  int
	Facility  int
	Severity  int
	Version   int
	Timestamp time.Time
	Hostname  string
	AppName   string
	ProcID    string
	MsgID     string
	Data      string
	Message   string
}

// Parse reads an RFC 5424 message, or an RFC 3164 message when the version field is missing.
func Parse(line []byte) (Message, error) {
	s := strings.TrimRight(string(line), "\r\n")
	if !strings.HasPrefix(s, "<") {
		return Message{}, fmt.Errorf("syslog: missing priority")
	}
	end := strings.IndexByte(s, '>')
	if end < 2 || end > 4 {
		return Message{}, fmt.Errorf("syslog: malformed priority")
	}
	pri, err := strconv.Atoi(s[1:end])
	if err != nil || pri < 0 || pri > maxPriority {
		return Message{}, fmt.Errorf("syslog: invalid priority %q", s[1:end])
	}
	m := Message{Priority: pri, Facility: pri &^ 7, Severity: pri & 7}
	rest := s[end+1:]
	if version, after, ok := splitVersion(rest); ok {
		m.Version = version
		return parse5424(m, after)
	}
	return parse3164(m, rest)
}

func splitVersion(s string) (int, string, bool) {
	i := 0
	for i < len(s) && i < 3 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i >= len(s) || s[i] != ' ' {
		return 0, "", false
	}
	version, err := strconv.Atoi(s[:i])
	if err != nil || version == 0 {
		return 0, "", false
	}
	return version, s[i+1:], true
}

func nextField(s string) (string, string) {
	before, after, ok := strings.Cut(s, " ")
	if !ok {
		return s, ""
	}
	return before, after
}

func parse5424(m Message, rest string) (Message, error) {
	var stamp string
	stamp, rest = nextField(rest)
	if stamp != nilValue && stamp != "" {
		ts, err := time.Parse(time.RFC3339Nano, stamp)
		if err != nil {
			return Message{}, fmt.Errorf("syslog: invalid timestamp %q: %w", stamp, err)
		}
		m.Timestamp = ts
	}
	for _, field := range []*string{&m.Hostname, &m.AppName, &m.ProcID, &m.MsgID} {
		var value string
		value, rest = nextField(rest)
		if value != nilValue {
			*field = value
		}
	}
	data, rest, err := scanStructuredData(rest)
	if err != nil {
		return Message{}, err
	}
	m.Data = data
	m.Message = strings.TrimPrefix(rest, bom)
	return m, nil
}

func scanStructuredData(s string) (string, string, error) {
	if s == "" {
		return "", "", nil
	}
	if strings.HasPrefix(s, nilValue) {
		return "", strings.TrimPrefix(s[1:], " "), nil
	}
	if s[0] != '[' {
		return "", "", fmt.Errorf("syslog: malformed structured data")
	}
	inElement, end := false, -1
	quoted := walkStructuredData(s, func(i int) bool {
		switch s[i] {
		case '[':
			inElement = true
		case ']':
			inElement = false
		case ' ':
			if !inElement {
				end = i
				return false
			}
		}
		return true
	})
	switch {
	case end >= 0:
		return s[:end], s[end+1:], nil
	case inElement || quoted:
		return "", "", fmt.Errorf("syslog: unterminated structured data")
	}
	return s, "", nil
}

// walkStructuredData visits each byte outside a quoted value until visit returns false, and reports an open quote.
func walkStructuredData(s string, visit func(i int) bool) bool {
	quoted, escaped := false, false
	for i := range len(s) {
		switch c := s[i]; {
		case escaped:
			escaped = false
		case quoted && c == '\\':
			escaped = true
		case quoted:
			quoted = c != '"'
		default:
			quoted = c == '"'
			if !visit(i) {
				return false
			}
		}
	}
	return quoted
}

func parse3164(m Message, rest string) (Message, error) {
	const stampLen = 15
	if len(rest) >= stampLen {
		if ts, err := time.Parse(time.Stamp, rest[:stampLen]); err == nil {
			current := now().UTC()
			m.Timestamp = time.Date(current.Year(), ts.Month(), ts.Day(),
				ts.Hour(), ts.Minute(), ts.Second(), 0, time.UTC)
			// RFC 3164 stamps carry no year; one more than a day ahead was sent last year.
			if m.Timestamp.After(current.Add(24 * time.Hour)) {
				m.Timestamp = m.Timestamp.AddDate(-1, 0, 0)
			}
			rest = strings.TrimPrefix(rest[stampLen:], " ")
		}
	}
	host, after := nextField(rest)
	if host == "" || strings.HasSuffix(host, ":") {
		m.Message = rest
		return m, nil
	}
	m.Hostname = host
	rest = after
	if i := strings.IndexByte(rest, ':'); i > 0 && !strings.Contains(rest[:i], " ") {
		tag := rest[:i]
		if b := strings.IndexByte(tag, '['); b > 0 && strings.HasSuffix(tag, "]") {
			m.ProcID = tag[b+1 : len(tag)-1]
			tag = tag[:b]
		}
		m.AppName = tag
		rest = strings.TrimPrefix(rest[i+1:], " ")
	}
	m.Message = rest
	return m, nil
}

func orNil(v string) string {
	if v == "" {
		return nilValue
	}
	return v
}

// Marshal writes m as RFC 5424; a zero Priority falls back to Facility | Severity.
func (m Message) Marshal() []byte {
	priority := m.Priority
	if priority == 0 {
		priority = m.Facility | m.Severity
	}
	msg := m.Message
	if strings.HasPrefix(msg, bom) {
		// Parse strips one leading BOM, so a message that starts with one needs another in front.
		msg = bom + msg
	}
	return fmt.Appendf(nil, "<%d>1 %s %s %s %s %s %s %s",
		priority,
		stamp(m.Timestamp),
		orNil(m.Hostname), orNil(m.AppName), orNil(m.ProcID),
		orNil(m.MsgID), orNil(m.Data), msg)
}

// RFC 5424 allows six fractional digits; three suffice unless the microseconds are set.
func stamp(t time.Time) string {
	switch {
	case t.IsZero():
		return nilValue
	case t.Nanosecond()/int(time.Microsecond)%1000 != 0:
		return t.Format(TimeFormatMicro)
	}
	return t.Format(TimeFormat)
}
