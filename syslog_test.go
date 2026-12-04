package syslogrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

const (
	waitTimeout = time.Second
	holdFor     = 100 * time.Millisecond
	pollEvery   = 10 * time.Millisecond
)

func eventually(t *testing.T, timeout time.Duration, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(pollEvery)
	}
}

func consistently(t *testing.T, d time.Duration, cond func() bool, what string) {
	t.Helper()
	for deadline := time.Now().Add(d); ; time.Sleep(pollEvery) {
		if !cond() {
			t.Fatalf("%s stopped holding", what)
		}
		if time.Now().After(deadline) {
			return
		}
	}
}

func receive[T any](t *testing.T, ch <-chan T, timeout time.Duration) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatalf("nothing received within %v", timeout)
		var zero T
		return zero
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Errorf("got error %v, want one containing %q", err, sub)
	}
}

func check[T comparable](t *testing.T, name string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s: got %v, want %v", name, got, want)
	}
}

type syncWriter struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

type collector struct {
	mu   sync.Mutex
	msgs []Message
}

func (c *collector) handle(_ context.Context, m Message) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, m)
}

func (c *collector) all() []Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Message(nil), c.msgs...)
}

func (c *collector) waitLen(t *testing.T, n int, timeout time.Duration) {
	t.Helper()
	eventually(t, timeout, func() bool { return len(c.all()) == n }, fmt.Sprintf("%d messages", n))
}

func (c *collector) holdLen(t *testing.T, n int, d time.Duration) {
	t.Helper()
	consistently(t, d, func() bool { return len(c.all()) == n }, fmt.Sprintf("%d messages", n))
}

func (c *collector) has(texts ...string) bool {
	seen := map[string]bool{}
	for _, m := range c.all() {
		seen[m.Message] = true
	}
	for _, s := range texts {
		if !seen[s] {
			return false
		}
	}
	return true
}

func startReceiver(t *testing.T, address string, opts ...func(*ReceiverOptions)) (*Receiver, *collector, context.CancelFunc) {
	t.Helper()
	c := &collector{}
	o := ReceiverOptions{Address: address, AppName: "test", Handler: c.handle}
	for _, fn := range opts {
		fn(&o)
	}
	recv, err := NewReceiver(o)
	must(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- recv.Run(ctx) }()
	eventually(t, waitTimeout, func() bool { return recv.Addr() != nil }, "the receiver address")

	return recv, c, func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: got %v, want nil", err)
			}
		case <-time.After(waitTimeout):
			t.Errorf("Run did not return within %v", waitTimeout)
		}
	}
}

func newMetrics(t *testing.T) (metric.Meter, func(name string, attrs ...attribute.KeyValue) int64) {
	reader := sdkmetric.NewManualReader()
	sum := func(name string, attrs ...attribute.KeyValue) int64 {
		var rm metricdata.ResourceMetrics
		must(t, reader.Collect(context.Background(), &rm))
		var total int64
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				data, ok := m.Data.(metricdata.Sum[int64])
				if !ok || m.Name != name {
					continue
				}
				for _, dp := range data.DataPoints {
					if matchesAll(dp.Attributes, attrs) {
						total += dp.Value
					}
				}
			}
		}
		return total
	}
	return sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test"), sum
}

func matchesAll(set attribute.Set, attrs []attribute.KeyValue) bool {
	for _, kv := range attrs {
		if v, ok := set.Value(kv.Key); !ok || v != kv.Value {
			return false
		}
	}
	return true
}

// Accept returns the next queued error, or a real connection when none is queued.
type scriptedListener struct {
	net.Listener
	errs chan error
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.errs:
		return nil, err
	default:
		return l.Listener.Accept()
	}
}

// Unix socket paths are capped near 108 bytes, so t.TempDir with long subtest names is too deep.
func sockPath(t *testing.T, name string) string {
	dir, err := os.MkdirTemp("", "syslog")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func sendFrame(t *testing.T, conn net.Conn, line string) {
	t.Helper()
	_, err := fmt.Fprintf(conn, "%d %s", len(line), line)
	must(t, err)
}

func TestTarget(t *testing.T) {
	t.Parallel()
	t.Run("defaults a bare host to udp and port 514", func(t *testing.T) {
		tg := Target("logs.example")
		check(t, "network", tg.Network(), "udp")
		check(t, "address", tg.Address(), "logs.example:514")
	})

	t.Run("takes the network from the scheme", func(t *testing.T) {
		check(t, "network", Target("tcp://logs.example:6514").Network(), "tcp")
		check(t, "address", Target("tcp://logs.example:6514").Address(), "logs.example:6514")
		check(t, "network", Target("udp://logs.example:601").Network(), "udp")
	})

	t.Run("adds the default port to a bracketed IPv6 host", func(t *testing.T) {
		tg := Target("tcp://[::1]")
		must(t, tg.Validate())
		check(t, "address", tg.Address(), "[::1]:514")
		wantErr(t, Target("tcp://[]").Validate(), "names no host")
	})

	t.Run("reads a bare path as a stream socket", func(t *testing.T) {
		tg := Target("/var/run/audit/egress.sock")
		check(t, "network", tg.Network(), "unix")
		check(t, "address", tg.Address(), "/var/run/audit/egress.sock")
	})

	t.Run("takes a datagram socket from the scheme", func(t *testing.T) {
		tg := Target("unixgram:///var/run/logging/syslog.sock")
		check(t, "network", tg.Network(), "unixgram")
		check(t, "address", tg.Address(), "/var/run/logging/syslog.sock")
	})

	t.Run("accepts every form it can dial", func(t *testing.T) {
		for _, valid := range []Target{
			"logs.example", "logs.example:601", "tcp://logs.example:601",
			"udp://logs.example:601", "/var/run/x.sock", "unix:///var/run/x.sock",
			"unixgram:///var/run/x.sock", "logs.example:1", "logs.example:65535",
		} {
			if err := valid.Validate(); err != nil {
				t.Errorf("Validate(%q): %v", valid, err)
			}
		}
	})

	t.Run("rejects what it cannot dial", func(t *testing.T) {
		wantErr(t, Target("").Validate(), "empty")
		wantErr(t, Target("http://logs.example:80").Validate(), "use tcp, udp, unix or unixgram")
		wantErr(t, Target("logs.example:0").Validate(), "want 1..65535")
		wantErr(t, Target("logs.example:65536").Validate(), "want 1..65535")
		wantErr(t, Target("unix://").Validate(), "names no socket path")
	})
}

func parse(t *testing.T, line string) Message {
	t.Helper()
	m, err := Parse([]byte(line))
	must(t, err)
	return m
}

func TestParse(t *testing.T) {
	t.Run("dates an RFC3164 stamp ahead of now in the previous year", func(t *testing.T) {
		t.Cleanup(func() { now = time.Now })
		now = func() time.Time { return time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC) }

		m := parse(t, "<34>Dec 31 23:00:00 myhost myapp: from last year")
		check(t, "timestamp", m.Timestamp, time.Date(2025, 12, 31, 23, 0, 0, 0, time.UTC))

		m = parse(t, "<34>Mar  1 12:00:00 myhost myapp: skewed clock")
		check(t, "year", m.Timestamp.Year(), 2026)
	})

	t.Run("reads an RFC5424 line with structured data", func(t *testing.T) {
		t.Parallel()
		m := parse(t, `<134>1 2026-08-14T10:11:12.345Z host app 42 msgid [meta sequenceId="7"] hello world`)
		check(t, "priority", m.Priority, 134)
		check(t, "facility", m.Facility, FacilityLocal0)
		check(t, "severity", m.Severity, SeverityInfo)
		check(t, "version", m.Version, 1)
		if want := time.Date(2026, 8, 14, 10, 11, 12, 345000000, time.UTC); !m.Timestamp.Equal(want) {
			t.Errorf("timestamp: got %v, want %v", m.Timestamp, want)
		}
		check(t, "hostname", m.Hostname, "host")
		check(t, "app", m.AppName, "app")
		check(t, "procid", m.ProcID, "42")
		check(t, "msgid", m.MsgID, "msgid")
		check(t, "data", m.Data, `[meta sequenceId="7"]`)
		check(t, "message", m.Message, "hello world")
	})

	t.Run("treats dashes as absent values", func(t *testing.T) {
		t.Parallel()
		m := parse(t, `<13>1 - - - - - - body`)
		check(t, "zero timestamp", m.Timestamp.IsZero(), true)
		check(t, "hostname", m.Hostname, "")
		check(t, "app", m.AppName, "")
		check(t, "data", m.Data, "")
		check(t, "message", m.Message, "body")
	})

	t.Run("keeps a bracket escaped inside a structured-data value", func(t *testing.T) {
		t.Parallel()
		m := parse(t, `<134>1 - h a 1 - [x k="a\]b" j="c d"] tail`)
		check(t, "data", m.Data, `[x k="a\]b" j="c d"]`)
		check(t, "message", m.Message, "tail")
	})

	t.Run("handles several structured-data elements", func(t *testing.T) {
		t.Parallel()
		m := parse(t, `<134>1 - h a 1 - [a x="1"][b y="2"] tail`)
		check(t, "data", m.Data, `[a x="1"][b y="2"]`)
		check(t, "message", m.Message, "tail")
	})

	t.Run("strips a leading BOM from the message", func(t *testing.T) {
		t.Parallel()
		check(t, "message", parse(t, "<134>1 - h a 1 - - \xef\xbb\xbfutf8 body").Message, "utf8 body")
	})

	t.Run("reads an RFC3164 line", func(t *testing.T) {
		t.Parallel()
		m := parse(t, "<34>Aug 14 10:11:12 myhost myapp[99]: something failed")
		check(t, "version", m.Version, 0)
		check(t, "severity", m.Severity, SeverityCritical)
		check(t, "hostname", m.Hostname, "myhost")
		check(t, "app", m.AppName, "myapp")
		check(t, "procid", m.ProcID, "99")
		check(t, "message", m.Message, "something failed")
		check(t, "month", m.Timestamp.Month(), time.August)
		check(t, "day", m.Timestamp.Day(), 14)
	})

	t.Run("reads an RFC3164 line with no pid", func(t *testing.T) {
		t.Parallel()
		m := parse(t, "<34>Aug  4 10:11:12 myhost myapp: no pid here")
		check(t, "app", m.AppName, "myapp")
		check(t, "procid", m.ProcID, "")
		check(t, "message", m.Message, "no pid here")
	})

	t.Run("tolerates a trailing newline", func(t *testing.T) {
		t.Parallel()
		check(t, "message", parse(t, "<134>1 - h a 1 - - body\n").Message, "body")
	})

	t.Run("accepts the lowest and highest priority", func(t *testing.T) {
		t.Parallel()
		for line, pri := range map[string]int{"<0>1 - h a 1 - - x": 0, "<191>1 - h a 1 - - x": 191} {
			check(t, line, parse(t, line).Priority, pri)
		}
	})

	t.Run("reads an RFC3164 line that ends after the timestamp", func(t *testing.T) {
		t.Parallel()
		m := parse(t, "<34>Aug 14 10:11:12")
		check(t, "day", m.Timestamp.Day(), 14)
		check(t, "message", m.Message, "")
	})

	t.Run("reads a bare version digit as an RFC3164 hostname", func(t *testing.T) {
		t.Parallel()
		check(t, "hostname", parse(t, "<13>1").Hostname, "1")
	})

	t.Run("needs a name before the colon or bracket of an RFC3164 tag", func(t *testing.T) {
		t.Parallel()
		m := parse(t, "<34>Aug 14 10:11:12 myhost :no tag")
		check(t, "app", m.AppName, "")
		check(t, "message", m.Message, ":no tag")

		m = parse(t, "<34>Aug 14 10:11:12 myhost [7]: no app")
		check(t, "app", m.AppName, "[7]")
		check(t, "procid", m.ProcID, "")
	})

	for _, tc := range []struct{ name, line string }{
		{"no priority", "plain text"},
		{"unterminated priority", "<134 1 - - - - - - x"},
		{"priority out of range", "<999>1 - - - - - - x"},
		{"priority just above range", "<192>1 - - - - - - x"},
		{"empty priority", "<>1 - - - - - - x"},
		{"non-numeric priority", "<abc>1 - - - - - - x"},
		{"unterminated structured data", `<134>1 - h a 1 - [x k="v"`},
		{"bad 5424 timestamp", "<134>1 not-a-time h a 1 - x"},
	} {
		t.Run("rejects malformed input/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse([]byte(tc.line)); err == nil {
				t.Errorf("Parse(%q): got nil error, want one", tc.line)
			}
		})
	}
}

func TestReceiver(t *testing.T) {
	t.Run("requires an address and a handler", func(t *testing.T) {
		_, err := NewReceiver(ReceiverOptions{Handler: func(context.Context, Message) {}})
		wantErr(t, err, "address is required")

		_, err = NewReceiver(ReceiverOptions{Address: "tcp://127.0.0.1:0"})
		wantErr(t, err, "handler is required")
	})

	t.Run("over mTLS", func(t *testing.T) {
		pki := newTestPKI()
		sender := "sender"
		start := func(t *testing.T) (*Receiver, *collector, context.CancelFunc) {
			return startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) {
				o.TLS = pki.server("receiver", sender)
			})
		}
		dial := func(recv *Receiver, id string) (*tls.Conn, error) {
			conn, err := tls.Dial("tcp", recv.Addr().String(), pki.client(id, "receiver"))
			if err == nil {
				err = conn.Handshake()
			}
			return conn, err
		}

		t.Run("accepts frames from the allowed peer", func(t *testing.T) {
			recv, got, stop := start(t)
			defer stop()

			conn, err := dial(recv, sender)
			must(t, err)
			defer conn.Close()

			sendFrame(t, conn, "<134>1 - h a 1 - - secured")
			got.waitLen(t, 1, waitTimeout)
			check(t, "message", got.all()[0].Message, "secured")
		})

		t.Run("closes a connection that never completes the handshake", func(t *testing.T) {
			recv, _, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) {
				o.TLS = pki.server("receiver", sender)
				o.HandshakeTimeout = 100 * time.Millisecond
			})
			defer stop()

			conn, err := net.Dial("tcp", recv.Addr().String())
			must(t, err)
			defer conn.Close()
			must(t, conn.SetReadDeadline(time.Now().Add(3*time.Second)))
			if _, err = conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Errorf("read: got %v, want %v", err, io.EOF)
			}
		})

		t.Run("drops frames from any other peer", func(t *testing.T) {
			recv, got, stop := start(t)
			defer stop()

			conn, err := dial(recv, "intruder")
			if err == nil {
				line := "<134>1 - h a 1 - - intruder"
				_, _ = fmt.Fprintf(conn, "%d %s", len(line), line)
				_, err = conn.Read(make([]byte, 1))
				_ = conn.Close()
			}
			if err == nil {
				t.Error("intruder: got nil error, want one")
			}
			got.holdLen(t, 0, 200*time.Millisecond)
		})
	})

	t.Run("holds connections beyond MaxConns until one closes", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) { o.MaxConns = 1 })
		defer stop()

		first, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		sendFrame(t, first, "<134>1 - h a 1 - - first")
		got.waitLen(t, 1, waitTimeout)

		second, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		defer second.Close()
		sendFrame(t, second, "<134>1 - h a 1 - - second")
		got.holdLen(t, 1, 200*time.Millisecond)

		_ = first.Close()
		got.waitLen(t, 2, waitTimeout)
	})

	t.Run("frees the slot of a client that stays silent past IdleTimeout", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.MaxConns = 1
			o.IdleTimeout = 100 * time.Millisecond
		})
		defer stop()

		silent, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		defer silent.Close()
		time.Sleep(20 * time.Millisecond)

		talker, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		defer talker.Close()
		_, err = io.WriteString(talker, "<134>1 - h a 1 - - waited\n")
		must(t, err)
		got.waitLen(t, 1, 2*time.Second)
	})

	for _, scheme := range []string{"unix", "unixgram"} {
		t.Run("labels received messages with the socket network/"+scheme, func(t *testing.T) {
			meter, sum := newMetrics(t)
			received, err := meter.Int64Counter("syslog.received")
			must(t, err)
			path := sockPath(t, "in.sock")
			_, got, stop := startReceiver(t, scheme+"://"+path, func(o *ReceiverOptions) { o.Received = received })
			defer stop()

			conn, err := net.Dial(scheme, path)
			must(t, err)
			defer conn.Close()
			_, err = io.WriteString(conn, "<134>1 - h a 1 - - local\n")
			must(t, err)
			got.waitLen(t, 1, waitTimeout)
			check(t, "received", sum("syslog.received", attribute.String(AttrTransport, scheme)), int64(1))
		})
	}

	t.Run("accepts octet-counted frames over tcp", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		defer conn.Close()

		sendFrame(t, conn, "<134>1 - h a 1 - - counted")
		got.waitLen(t, 1, waitTimeout)
		check(t, "message", got.all()[0].Message, "counted")
	})

	t.Run("counts the connections it holds open", func(t *testing.T) {
		reader := sdkmetric.NewManualReader()
		conns, err := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test").
			Int64UpDownCounter("syslog.connections")
		must(t, err)
		open := func() int64 {
			var rm metricdata.ResourceMetrics
			must(t, reader.Collect(context.Background(), &rm))
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "syslog.connections" {
						return sum.DataPoints[0].Value
					}
				}
			}
			return -1
		}
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) { o.Connections = conns })
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		_, err = io.WriteString(conn, "<134>1 - h a 1 - - hi\n")
		must(t, err)
		got.waitLen(t, 1, waitTimeout)
		check(t, "open connections", open(), int64(1))

		must(t, conn.Close())
		eventually(t, waitTimeout, func() bool { return open() == 0 }, "zero open connections")
	})

	t.Run("accepts newline-delimited frames over tcp", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		defer conn.Close()

		_, err = io.WriteString(conn, "<134>1 - h a 1 - - first\n<134>1 - h a 1 - - second\n")
		must(t, err)

		got.waitLen(t, 2, waitTimeout)
		check(t, "first", got.all()[0].Message, "first")
		check(t, "second", got.all()[1].Message, "second")
	})

	t.Run("accepts datagrams over udp", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "udp://127.0.0.1:0")
		defer stop()

		conn, err := net.Dial("udp", recv.Addr().String())
		must(t, err)
		defer conn.Close()

		_, err = io.WriteString(conn, "<134>1 - h a 1 - - datagram")
		must(t, err)

		got.waitLen(t, 1, waitTimeout)
		check(t, "message", got.all()[0].Message, "datagram")
	})

	t.Run("reports an unparseable frame without dropping the connection state", func(t *testing.T) {
		var invalid []error
		var mu sync.Mutex
		recv, got, stop := startReceiver(t, "udp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.OnInvalid = func(err error, _ []byte) {
				mu.Lock()
				defer mu.Unlock()
				invalid = append(invalid, err)
			}
		})
		defer stop()

		conn, err := net.Dial("udp", recv.Addr().String())
		must(t, err)
		defer conn.Close()

		_, err = io.WriteString(conn, "this is not syslog")
		must(t, err)

		eventually(t, waitTimeout, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return len(invalid) == 1
		}, "one invalid frame")
		check(t, "messages", len(got.all()), 0)
	})

	t.Run("refuses a counted frame larger than the limit", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.MaxMessageSize = 64
		})
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		must(t, err)
		defer conn.Close()

		_, err = io.WriteString(conn, "100000 <134>1 - h a 1 - - too big")
		must(t, err)

		got.holdLen(t, 0, 200*time.Millisecond)
	})

	t.Run("when Accept fails", func(t *testing.T) {
		scripted := func(t *testing.T) *scriptedListener {
			inner, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			return &scriptedListener{Listener: inner, errs: make(chan error, 8)}
		}

		t.Run("retries a temporary error", func(t *testing.T) {
			lis := scripted(t)
			lis.errs <- syscall.EMFILE
			lis.errs <- syscall.EMFILE
			recv, got, stop := startReceiver(t, "", func(o *ReceiverOptions) { o.Listener = lis })
			defer stop()

			conn, err := net.Dial("tcp", recv.Addr().String())
			must(t, err)
			defer conn.Close()
			_, err = io.WriteString(conn, "<134>1 - h a 1 - - after retry\n")
			must(t, err)
			got.waitLen(t, 1, waitTimeout)
		})

		t.Run("returns a fatal error without waiting on open connections", func(t *testing.T) {
			lis := scripted(t)
			recv, err := NewReceiver(ReceiverOptions{Listener: lis, Handler: func(context.Context, Message) {}})
			must(t, err)
			done := make(chan error, 1)
			go func() { done <- recv.Run(context.Background()) }()
			eventually(t, waitTimeout, func() bool { return recv.Addr() != nil }, "the receiver address")

			conn, err := net.Dial("tcp", recv.Addr().String())
			must(t, err)
			defer conn.Close()
			time.Sleep(100 * time.Millisecond)
			lis.errs <- fmt.Errorf("listener broke")
			wake, err := net.Dial("tcp", recv.Addr().String())
			must(t, err)
			defer wake.Close()
			if err := receive(t, done, 2*time.Second); err == nil || err.Error() != "listener broke" {
				t.Errorf("Run: got %v, want listener broke", err)
			}
		})
	})

	t.Run("stops cleanly when the context is cancelled", func(t *testing.T) {
		_, _, stop := startReceiver(t, "tcp://127.0.0.1:0")
		stop()
	})
}

func newRelay(target Target, opts ...func(*RelayOptions)) *Relay {
	o := RelayOptions{AppName: "test", Stdout: io.Discard}
	for _, fn := range opts {
		fn(&o)
	}
	r := NewRelay(o)
	r.SetTargets([]Target{target})
	return r
}

func targetFor(addr net.Addr, protocol string) Target {
	return Target(strings.ToLower(protocol) + "://" + addr.String())
}

func TestRelay(t *testing.T) {
	t.Run("delivers a record over mTLS to a TLS receiver", func(t *testing.T) {
		pki := newTestPKI()
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.TLS = pki.server("receiver", "sender")
		})
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "tcp"), func(o *RelayOptions) {
			o.TLS = pki.client("sender", "receiver")
		})
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "PROTECT over tls")
		got.waitLen(t, 1, waitTimeout)
		check(t, "message", got.all()[0].Message, "PROTECT over tls")
	})

	t.Run("delivers a record to a tcp target that the receiver can parse", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "PROTECT strategy=ssn")

		got.waitLen(t, 1, waitTimeout)
		m := got.all()[0]
		check(t, "message", m.Message, "PROTECT strategy=ssn")
		check(t, "app", m.AppName, "test")
		check(t, "severity", m.Severity, SeverityInfo)
		check(t, "facility", m.Facility, FacilityLocal0)
		check(t, "data", m.Data, `[meta sequenceId="1"]`)
	})

	t.Run("delivers a record to a udp target", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "udp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "UDP"))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityAudit, SeverityWarning, "over udp")

		got.waitLen(t, 1, waitTimeout)
		check(t, "message", got.all()[0].Message, "over udp")
	})

	t.Run("numbers records in sequence", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		for i := range 3 {
			relay.Record(FacilityLocal0, SeverityInfo, fmt.Sprintf("record-%d", i))
		}

		got.waitLen(t, 3, waitTimeout)
		for i, m := range got.all() {
			check(t, "message", m.Message, fmt.Sprintf("record-%d", i))
			check(t, "data", m.Data, fmt.Sprintf(`[meta sequenceId="%d"]`, i+1))
		}
	})

	t.Run("writes the rfc5424 form to stdout by default", func(t *testing.T) {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out})
		defer relay.Shutdown(time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "to stdout")
		eventually(t, waitTimeout, func() bool { return strings.Contains(out.String(), "<134>1 ") }, "an rfc5424 line")
		if !strings.Contains(out.String(), "to stdout") {
			t.Errorf("stdout %q lacks the record", out.String())
		}
	})

	t.Run("writes the bsd form to stdout when asked", func(t *testing.T) {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out, StdoutBSD: true})
		defer relay.Shutdown(time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "bsd style")
		eventually(t, waitTimeout, func() bool { return strings.Contains(out.String(), "test[") }, "a bsd line")
		if strings.Contains(out.String(), "<134>1 ") {
			t.Errorf("stdout %q holds an rfc5424 line", out.String())
		}
	})

	t.Run("truncates a record beyond the maximum size", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"), func(o *RelayOptions) {
			o.MaxMessageSize = 128
		})
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 500))

		got.waitLen(t, 1, waitTimeout)
		if n := len(got.all()[0].Message); n >= 500 {
			t.Errorf("message length: got %d, want < 500", n)
		}
	})

	t.Run("truncates a record to a frame the receiver of the same limit accepts", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0", func(o *ReceiverOptions) { o.MaxMessageSize = 128 })
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"), func(o *RelayOptions) { o.MaxMessageSize = 128 })
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 500))
		got.waitLen(t, 1, waitTimeout)
	})

	t.Run("cuts a record at the maximum size back to a whole rune", func(t *testing.T) {
		check(t, "truncate", string(truncate([]byte("a\xc3"))), "a")
	})

	t.Run("drops on a full queue by default rather than blocking", func(t *testing.T) {
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard, QueueDepth: 1})
		defer relay.Shutdown(time.Second)

		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 500 {
				relay.Record(FacilityLocal0, SeverityInfo, "flood")
			}
		}()
		receive(t, done, 5*time.Second)
	})

	t.Run("applies backpressure instead of dropping when asked to block", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"), func(o *RelayOptions) {
			o.QueueDepth = 1
			o.OnFull = BlockOnFull
			o.FullTimeout = 5 * time.Second
		})
		defer relay.Shutdown(5 * time.Second)

		const n = 200
		for i := range n {
			relay.Record(FacilityLocal0, SeverityInfo, fmt.Sprintf("kept-%d", i))
		}
		got.waitLen(t, n, 10*time.Second)
	})

	t.Run("drains queued records on shutdown", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		for i := range 20 {
			relay.Record(FacilityLocal0, SeverityInfo, fmt.Sprintf("pending-%d", i))
		}
		relay.Shutdown(5 * time.Second)

		got.waitLen(t, 20, 5*time.Second)
	})

	t.Run("counts a record as dropped once it is closing", func(t *testing.T) {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out})
		relay.Shutdown(time.Second)

		before := out.String()
		relay.Record(FacilityLocal0, SeverityInfo, "after shutdown")
		consistently(t, holdFor, func() bool { return out.String() == before }, "unchanged stdout")
	})

	t.Run("starts no target after Shutdown", func(t *testing.T) {
		relay := NewRelay(RelayOptions{AppName: "test"})
		relay.Shutdown(time.Second)
		relay.SetTargets([]Target{"tcp://127.0.0.1:1"})
		relay.mu.Lock()
		defer relay.mu.Unlock()
		check(t, "conns", len(relay.conns), 0)
	})

	t.Run("counts the records queued for a removed target as dropped", func(t *testing.T) {
		dead, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		must(t, dead.Close())
		meter, sum := newMetrics(t)
		relay := newRelay(Target("tcp://"+dead.Addr().String()), func(o *RelayOptions) {
			o.FailureCooldown = time.Minute
			o.Meter = meter
		})
		defer relay.Shutdown(time.Second)

		for range 3 {
			relay.Record(FacilityLocal0, SeverityInfo, "stranded")
		}
		time.Sleep(100 * time.Millisecond)
		relay.SetTargets(nil)
		eventually(t, waitTimeout, func() bool {
			return sum("syslog.dropped", attribute.String(AttrErrorType, DropTargetRemoved)) == 3
		}, "3 records dropped as target removed")
	})

	t.Run("accounts for every record recorded during Shutdown", func(t *testing.T) {
		recv, _, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()
		for range 20 {
			meter, sum := newMetrics(t)
			relay := newRelay(targetFor(recv.Addr(), "tcp"), func(o *RelayOptions) {
				o.Stdout = nil
				o.Meter = meter
			})
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					for range 50 {
						relay.Record(FacilityLocal0, SeverityInfo, "racing")
					}
				})
			}
			relay.Shutdown(5 * time.Second)
			wg.Wait()
			check(t, "forwarded+dropped", sum("syslog.forwarded")+sum("syslog.dropped"), int64(400))
		}
	})

	t.Run("replaces targets without disturbing the survivors", func(t *testing.T) {
		first, gotFirst, stopFirst := startReceiver(t, "tcp://127.0.0.1:0")
		defer stopFirst()
		second, gotSecond, stopSecond := startReceiver(t, "tcp://127.0.0.1:0")
		defer stopSecond()

		relay := newRelay(targetFor(first.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "to first")
		gotFirst.waitLen(t, 1, waitTimeout)

		relay.SetTargets([]Target{targetFor(second.Addr(), "TCP")})
		relay.Record(FacilityLocal0, SeverityInfo, "to second")

		gotSecond.waitLen(t, 1, waitTimeout)
		check(t, "message", gotSecond.all()[0].Message, "to second")
		gotFirst.holdLen(t, 1, 200*time.Millisecond)
	})

	t.Run("forwards a parsed message without restamping its origin", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		origin := parse(t, `<134>1 2024-03-01T04:05:06.000Z grpcpn-0 grpcpn 42 audit [meta ref="7"] PROTECT strategy=ssn`)
		relay.Forward(origin)

		got.waitLen(t, 1, waitTimeout)
		forwarded := got.all()[0]
		check(t, "data", forwarded.Data, `[meta sequenceId="1" ref="7"]`)
		forwarded.Data = origin.Data
		check(t, "forwarded", forwarded, origin)
	})

	t.Run("stamps the sequence where syslog-ng puts it", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		for _, data := range []string{"", `[other x="1"]`, `[meta ref="7"][other x="1"]`} {
			relay.Forward(parse(t, `<134>1 2024-03-01T04:05:06.000Z h app 42 mid `+orNil(data)+` body`))
		}

		got.waitLen(t, 3, waitTimeout)
		all := got.all()
		check(t, "data 0", all[0].Data, `[meta sequenceId="1"]`)
		check(t, "data 1", all[1].Data, `[other x="1"][meta sequenceId="2"]`)
		check(t, "data 2", all[2].Data, `[meta sequenceId="3" ref="7"][other x="1"]`)
	})

	for _, tc := range []struct{ name, data, want string }{
		{"no data", "", `[meta sequenceId="9"]`},
		{"empty meta", `[meta]`, `[meta sequenceId="9"]`},
		{"meta after another element", `[a x="1"][meta ref="7"]`, `[a x="1"][meta sequenceId="9" ref="7"]`},
		{"meta text inside a quoted value", `[x k="a][meta y"]`, `[x k="a][meta y"][meta sequenceId="9"]`},
		{"escaped quote before meta text", `[x k="a\"][meta y"]`, `[x k="a\"][meta y"][meta sequenceId="9"]`},
		{"existing sequence first", `[meta sequenceId="5" ref="7"]`, `[meta sequenceId="9" ref="7"]`},
		{"existing sequence last", `[meta ref="7" sequenceId="5"]`, `[meta sequenceId="9" ref="7"]`},
		{"quoted space in meta", `[meta ref="a b"]`, `[meta sequenceId="9" ref="a b"]`},
	} {
		t.Run("stamps the sequence into the meta element/"+tc.name, func(t *testing.T) {
			check(t, "withSequence", withSequence(tc.data, 9), tc.want)
		})
	}

	t.Run("writes a forwarded message to stdout unchanged", func(t *testing.T) {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out})
		defer relay.Shutdown(time.Second)

		relay.Forward(parse(t, `<134>1 2024-03-01T04:05:06.000Z grpcpn-0 grpcpn 42 - - forwarded body`))

		eventually(t, waitTimeout, func() bool { return strings.Contains(out.String(), "forwarded body") }, "the forwarded body")
		for _, want := range []string{"grpcpn-0 grpcpn 42", `[meta sequenceId="1"]`} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("stdout %q lacks %q", out.String(), want)
			}
		}
	})

	t.Run("resends a record the peer refuses after closing an idle connection", func(t *testing.T) {
		path := sockPath(t, "cycling.sock")
		listener, err := net.Listen("unix", path)
		must(t, err)
		defer listener.Close()

		lines := make(chan string, 8)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				// One frame per connection, the way the egress proxy caps connection duration.
				if frame, err := readFrame(bufio.NewReader(conn), DefaultMaxMessageSize); err == nil {
					lines <- string(frame)
				}
				_ = conn.Close()
			}
		}()

		relay := newRelay(Target("unix://" + path))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "before the close")
		if line := receive(t, lines, waitTimeout); !strings.Contains(line, "before the close") {
			t.Errorf("got %q, want it to contain %q", line, "before the close")
		}

		relay.Record(FacilityLocal0, SeverityInfo, "after the close")
		if line := receive(t, lines, 5*time.Second); !strings.Contains(line, "after the close") {
			t.Errorf("got %q, want it to contain %q", line, "after the close")
		}
	})

	t.Run("caps a udp record at the datagram limit", func(t *testing.T) {
		recv, got, stop := startReceiver(t, "udp://127.0.0.1:0", func(o *ReceiverOptions) { o.MaxMessageSize = 1 << 20 })
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "udp"), func(o *RelayOptions) { o.MaxMessageSize = 1 << 20 })
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 70000))
		got.waitLen(t, 1, waitTimeout)
		if n := len(got.all()[0].Message); n >= 65507 {
			t.Errorf("message length: got %d, want < 65507", n)
		}
	})

	t.Run("drops a record the target can never take and moves on", func(t *testing.T) {
		path := sockPath(t, "gram.sock")
		_, got, stop := startReceiver(t, "unixgram://"+path, func(o *ReceiverOptions) { o.MaxMessageSize = 1 << 20 })
		defer stop()
		meter, sum := newMetrics(t)

		relay := newRelay(Target("unixgram://"+path), func(o *RelayOptions) {
			o.MaxMessageSize = 1 << 20
			o.FailureCooldown = time.Minute
			o.Meter = meter
		})
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 512<<10))
		relay.Record(FacilityLocal0, SeverityInfo, "small")
		eventually(t, waitTimeout, func() bool { return got.has("small") }, "the small record")
		check(t, "send-failed drops", sum("syslog.dropped", attribute.String(AttrErrorType, DropSendFailed)), int64(1))
	})

	t.Run("octet-counts frames on a unix stream target", func(t *testing.T) {
		path := sockPath(t, "egress.sock")
		listener, err := net.Listen("unix", path)
		must(t, err)
		defer listener.Close()

		frames := make(chan string, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, 512)
			n, _ := conn.Read(buf)
			frames <- string(buf[:n])
		}()

		relay := newRelay(Target("unix://" + path))
		defer relay.Shutdown(2 * time.Second)
		relay.Record(FacilityLocal0, SeverityInfo, "over a socket")

		frame := receive(t, frames, waitTimeout)
		count, body, ok := strings.Cut(frame, " ")
		if !ok {
			t.Fatalf("frame %q has no octet count", frame)
		}
		n, err := strconv.Atoi(count)
		must(t, err)
		check(t, "octet count", n, len(body))
		if !strings.Contains(body, "over a socket") {
			t.Errorf("body %q lacks the record", body)
		}
	})
}

func TestRelayOptionsTimings(t *testing.T) {
	t.Run("keeps the defaults", func(t *testing.T) {
		check(t, "dial", DefaultDialTimeout, 2*time.Second)
		check(t, "cooldown", DefaultFailureCooldown, time.Second)
		check(t, "log", DefaultLogInterval, 30*time.Second)
		check(t, "age", DefaultMaxConnAge, 20*time.Second)
		check(t, "write", DefaultWriteTimeout, 10*time.Second)
	})

	for _, tc := range []struct {
		name     string
		field    func(*RelayOptions) *time.Duration
		fallback time.Duration
	}{
		{"dial", func(o *RelayOptions) *time.Duration { return &o.DialTimeout }, DefaultDialTimeout},
		{"cooldown", func(o *RelayOptions) *time.Duration { return &o.FailureCooldown }, DefaultFailureCooldown},
		{"log", func(o *RelayOptions) *time.Duration { return &o.LogInterval }, DefaultLogInterval},
		{"age", func(o *RelayOptions) *time.Duration { return &o.MaxConnAge }, DefaultMaxConnAge},
		{"write", func(o *RelayOptions) *time.Duration { return &o.WriteTimeout }, DefaultWriteTimeout},
	} {
		t.Run("resolves the "+tc.name+" timing as field, then default", func(t *testing.T) {
			o := RelayOptions{}
			o.applyDefaults()
			check(t, "default", *tc.field(&o), tc.fallback)

			o = RelayOptions{}
			*tc.field(&o) = 7 * time.Second
			o.applyDefaults()
			check(t, "field", *tc.field(&o), 7*time.Second)
		})
	}

	t.Run("redials a target once the connection is older than MaxConnAge", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		defer lis.Close()
		var accepted atomic.Int32
		go func() {
			for {
				c, err := lis.Accept()
				if err != nil {
					return
				}
				accepted.Add(1)
				go func() { _, _ = io.Copy(io.Discard, c) }()
			}
		}()
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard, MaxConnAge: 20 * time.Millisecond})
		relay.SetTargets([]Target{Target("tcp://" + lis.Addr().String())})
		defer relay.Shutdown(time.Second)
		relay.Record(FacilityLocal0, SeverityInfo, "first")
		eventually(t, waitTimeout, func() bool { return accepted.Load() == 1 }, "one accepted connection")
		relay.Record(FacilityLocal0, SeverityInfo, "young")
		consistently(t, 5*time.Millisecond, func() bool { return accepted.Load() == 1 }, "one accepted connection")
		time.Sleep(30 * time.Millisecond)
		relay.Record(FacilityLocal0, SeverityInfo, "old")
		eventually(t, waitTimeout, func() bool { return accepted.Load() == 2 }, "two accepted connections")
	})

	t.Run("with a peer that stops reading", func(t *testing.T) {
		stalledPeer := func(t *testing.T) (net.Listener, *atomic.Int32) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			accepted := &atomic.Int32{}
			go func() {
				var held []net.Conn
				defer func() {
					for _, c := range held {
						_ = c.Close()
					}
				}()
				for {
					c, err := lis.Accept()
					if err != nil {
						return
					}
					held = append(held, c)
					accepted.Add(1)
				}
			}()
			t.Cleanup(func() { _ = lis.Close() })
			return lis, accepted
		}
		flood := func(relay *Relay) {
			for range 400 {
				relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 60000))
			}
		}

		t.Run("redials once a write outlasts WriteTimeout", func(t *testing.T) {
			lis, accepted := stalledPeer(t)
			relay := NewRelay(RelayOptions{AppName: "test", WriteTimeout: 100 * time.Millisecond,
				FailureCooldown: 10 * time.Millisecond})
			relay.SetTargets([]Target{Target("tcp://" + lis.Addr().String())})
			defer relay.Shutdown(time.Second)
			flood(relay)
			eventually(t, 5*time.Second, func() bool { return accepted.Load() >= 2 }, "a second connection")
		})

		t.Run("removes the target without waiting on the write", func(t *testing.T) {
			lis, accepted := stalledPeer(t)
			relay := NewRelay(RelayOptions{AppName: "test"})
			relay.SetTargets([]Target{Target("tcp://" + lis.Addr().String())})
			defer relay.Shutdown(time.Second)
			flood(relay)
			eventually(t, waitTimeout, func() bool { return accepted.Load() == 1 }, "one accepted connection")
			time.Sleep(200 * time.Millisecond)

			done := make(chan struct{})
			go func() {
				defer close(done)
				relay.SetTargets(nil)
			}()
			receive(t, done, 2*time.Second)
		})
	})

	t.Run("keeps a failed record and resends it once the target is back", func(t *testing.T) {
		dead, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		addr := dead.Addr().String()
		must(t, dead.Close())
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard, FailureCooldown: 10 * time.Millisecond})
		relay.SetTargets([]Target{Target("tcp://" + addr)})
		defer relay.Shutdown(time.Second)
		relay.Record(FacilityLocal0, SeverityInfo, "held")
		time.Sleep(50 * time.Millisecond)

		_, got, stop := startReceiver(t, "tcp://"+addr)
		defer stop()
		relay.Record(FacilityLocal0, SeverityInfo, "next")
		eventually(t, 500*time.Millisecond, func() bool { return got.has("held", "next") }, "held and next")
	})

	for _, tc := range []struct {
		name   string
		broken func(t *testing.T) Target
	}{
		{"when the first target refuses connections", func(t *testing.T) Target {
			dead, err := net.Listen("tcp", "127.0.0.1:0")
			must(t, err)
			must(t, dead.Close())
			return Target("tcp://" + dead.Addr().String())
		}},
		{"when the first target's host does not resolve", func(*testing.T) Target {
			return Target("tcp://syslog.invalid:514")
		}},
	} {
		t.Run("keeps delivering to a working target beside a broken one/"+tc.name, func(t *testing.T) {
			recv, got, stop := startReceiver(t, "tcp://127.0.0.1:0")
			defer stop()
			relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard})
			relay.SetTargets([]Target{tc.broken(t), Target("tcp://" + recv.Addr().String())})
			defer relay.Shutdown(time.Second)

			relay.Record(FacilityLocal0, SeverityInfo, "first")
			relay.Record(FacilityLocal0, SeverityInfo, "second")
			eventually(t, waitTimeout, func() bool { return got.has("first", "second") }, "first and second")
		})
	}
}

func TestReadFrame(t *testing.T) {
	t.Parallel()
	read := func(s string, max int) ([]byte, error) {
		return readFrame(bufio.NewReader(strings.NewReader(s)), max)
	}
	frame := func(t *testing.T, s string, max int) string {
		t.Helper()
		f, err := read(s, max)
		must(t, err)
		return string(f)
	}

	t.Run("reads a counted frame of exactly the stated length", func(t *testing.T) {
		check(t, "frame", frame(t, "5 abcdeleftover", 64), "abcde")
	})

	t.Run("reads a line frame up to the newline", func(t *testing.T) {
		check(t, "frame", frame(t, "<13>hello\nnext", 64), "<13>hello\n")
	})

	t.Run("returns a trailing unterminated line at EOF", func(t *testing.T) {
		check(t, "frame", frame(t, "<13>no newline", 64), "<13>no newline")
	})

	t.Run("reads counted and line frames of exactly the limit", func(t *testing.T) {
		check(t, "counted length", len(frame(t, "16 "+strings.Repeat("x", 16), 16)), 16)
		check(t, "line length", len(frame(t, strings.Repeat("x", 15)+"\n", 16)), 16)
	})

	t.Run("rejects a counted frame over the limit", func(t *testing.T) {
		_, err := read("100 abc", 16)
		wantErr(t, err, "exceeds 16")
	})

	t.Run("rejects a line frame over the limit", func(t *testing.T) {
		_, err := read(strings.Repeat("x", 100)+"\n", 16)
		wantErr(t, err, "exceeds 16")
	})

	t.Run("rejects an over-long octet count", func(t *testing.T) {
		_, err := read("12345678901 x", 64)
		wantErr(t, err, "octet count too long")
	})
}

func TestMessageMarshal(t *testing.T) {
	t.Run("round-trips an RFC5424 line through Parse", func(t *testing.T) {
		want := Message{
			Facility:  FacilityAudit,
			Severity:  SeverityInfo,
			Timestamp: time.Date(2026, 6, 17, 10, 5, 0, 0, time.UTC),
			Hostname:  "agg-0",
			AppName:   "audit-aggregator",
			ProcID:    "42",
			Data:      `[meta sequenceId="7"]`,
			Message:   `{"event":"evidence"}`,
		}
		got, err := Parse(want.Marshal())
		must(t, err)
		check(t, "facility", got.Facility, want.Facility)
		check(t, "severity", got.Severity, want.Severity)
		check(t, "timestamp", got.Timestamp, want.Timestamp)
		check(t, "hostname", got.Hostname, want.Hostname)
		check(t, "app", got.AppName, want.AppName)
		check(t, "procid", got.ProcID, want.ProcID)
		check(t, "data", got.Data, want.Data)
		check(t, "message", got.Message, want.Message)
	})

	t.Run("writes a nil value for every absent field", func(t *testing.T) {
		if line := string(Message{Severity: SeverityInfo, Message: "x"}.Marshal()); !strings.Contains(line, "- - - - ") {
			t.Errorf("got %q, want it to contain %q", line, "- - - - ")
		}
	})

	t.Run("writes a nil value for an absent timestamp", func(t *testing.T) {
		check(t, "line", string(Message{Priority: 13, Message: "x"}.Marshal()), "<13>1 - - - - - - x")
	})

	t.Run("re-marshals a parsed line byte for byte", func(t *testing.T) {
		for _, line := range []string{
			`<134>1 2024-03-01T04:05:06.000Z h a 1 - - x`,
			`<134>1 2024-03-01T04:05:06.123Z h a 1 - [m k="v"] x`,
			`<134>1 2024-03-01T04:05:06.123456+02:00 h a 1 - - x`,
			`<134>1 2024-03-01T04:05:06.000-07:30 h a 1 m - x`,
			`<134>1 - h a 1 - - x`,
		} {
			check(t, "line", string(parse(t, line).Marshal()), line)
		}
	})

	t.Run("derives the priority from facility and severity", func(t *testing.T) {
		if line := string(Message{Facility: FacilityAudit, Severity: SeverityError}.Marshal()); !strings.HasPrefix(line, "<107>1 ") {
			t.Errorf("got %q, want prefix %q", line, "<107>1 ")
		}
	})

	t.Run("keeps an explicit priority", func(t *testing.T) {
		if line := string(Message{Priority: 13}.Marshal()); !strings.HasPrefix(line, "<13>1 ") {
			t.Errorf("got %q, want prefix %q", line, "<13>1 ")
		}
	})
}
