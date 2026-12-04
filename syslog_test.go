package syslogrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestSyslog(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "syslog suite")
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

func startReceiver(address string, opts ...func(*ReceiverOptions)) (*Receiver, *collector, context.CancelFunc) {
	c := &collector{}
	o := ReceiverOptions{Address: address, AppName: "test", Handler: c.handle}
	for _, fn := range opts {
		fn(&o)
	}
	recv, err := NewReceiver(o)
	Expect(err).NotTo(HaveOccurred())

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- recv.Run(ctx) }()
	Eventually(recv.Addr).ShouldNot(BeNil())

	return recv, c, func() {
		cancel()
		Eventually(done).Should(Receive(BeNil()))
	}
}

func newMetrics() (metric.Meter, func(name string, attrs ...attribute.KeyValue) int64) {
	reader := sdkmetric.NewManualReader()
	sum := func(name string, attrs ...attribute.KeyValue) int64 {
		var rm metricdata.ResourceMetrics
		Expect(reader.Collect(context.Background(), &rm)).To(Succeed())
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

var _ = Describe("Target", func() {
	It("defaults a bare host to udp and port 514", func() {
		t := Target("logs.example")
		Expect(t.Network()).To(Equal("udp"))
		Expect(t.Address()).To(Equal("logs.example:514"))
	})

	It("takes the network from the scheme", func() {
		Expect(Target("tcp://logs.example:6514").Network()).To(Equal("tcp"))
		Expect(Target("tcp://logs.example:6514").Address()).To(Equal("logs.example:6514"))
		Expect(Target("udp://logs.example:601").Network()).To(Equal("udp"))
	})

	It("adds the default port to a bracketed IPv6 host", func() {
		t := Target("tcp://[::1]")
		Expect(t.Validate()).To(Succeed())
		Expect(t.Address()).To(Equal("[::1]:514"))
		Expect(Target("tcp://[]").Validate()).To(MatchError(ContainSubstring("names no host")))
	})

	It("reads a bare path as a stream socket", func() {
		t := Target("/var/run/audit/egress.sock")
		Expect(t.Network()).To(Equal("unix"))
		Expect(t.Address()).To(Equal("/var/run/audit/egress.sock"))
	})

	It("takes a datagram socket from the scheme", func() {
		t := Target("unixgram:///var/run/logging/syslog.sock")
		Expect(t.Network()).To(Equal("unixgram"))
		Expect(t.Address()).To(Equal("/var/run/logging/syslog.sock"))
	})

	It("accepts every form it can dial", func() {
		for _, valid := range []Target{
			"logs.example", "logs.example:601", "tcp://logs.example:601",
			"udp://logs.example:601", "/var/run/x.sock", "unix:///var/run/x.sock",
			"unixgram:///var/run/x.sock", "logs.example:1", "logs.example:65535",
		} {
			Expect(valid.Validate()).To(Succeed(), string(valid))
		}
	})

	It("rejects what it cannot dial", func() {
		Expect(Target("").Validate()).To(MatchError(ContainSubstring("empty")))
		Expect(Target("http://logs.example:80").Validate()).To(MatchError(ContainSubstring("use tcp, udp, unix or unixgram")))
		Expect(Target("logs.example:0").Validate()).To(MatchError(ContainSubstring("want 1..65535")))
		Expect(Target("logs.example:65536").Validate()).To(MatchError(ContainSubstring("want 1..65535")))
		Expect(Target("unix://").Validate()).To(MatchError(ContainSubstring("names no socket path")))
	})
})

var _ = Describe("Parse", func() {
	It("reads an RFC5424 line with structured data", func() {
		m, err := Parse([]byte(`<134>1 2026-08-14T10:11:12.345Z host app 42 msgid [meta sequenceId="7"] hello world`))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Priority).To(Equal(134))
		Expect(m.Facility).To(Equal(FacilityLocal0))
		Expect(m.Severity).To(Equal(SeverityInfo))
		Expect(m.Version).To(Equal(1))
		Expect(m.Timestamp).To(BeTemporally("==", time.Date(2026, 8, 14, 10, 11, 12, 345000000, time.UTC)))
		Expect(m.Hostname).To(Equal("host"))
		Expect(m.AppName).To(Equal("app"))
		Expect(m.ProcID).To(Equal("42"))
		Expect(m.MsgID).To(Equal("msgid"))
		Expect(m.Data).To(Equal(`[meta sequenceId="7"]`))
		Expect(m.Message).To(Equal("hello world"))
	})

	It("treats dashes as absent values", func() {
		m, err := Parse([]byte(`<13>1 - - - - - - body`))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Timestamp.IsZero()).To(BeTrue())
		Expect(m.Hostname).To(BeEmpty())
		Expect(m.AppName).To(BeEmpty())
		Expect(m.Data).To(BeEmpty())
		Expect(m.Message).To(Equal("body"))
	})

	It("keeps a bracket escaped inside a structured-data value", func() {
		m, err := Parse([]byte(`<134>1 - h a 1 - [x k="a\]b" j="c d"] tail`))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Data).To(Equal(`[x k="a\]b" j="c d"]`))
		Expect(m.Message).To(Equal("tail"))
	})

	It("handles several structured-data elements", func() {
		m, err := Parse([]byte(`<134>1 - h a 1 - [a x="1"][b y="2"] tail`))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Data).To(Equal(`[a x="1"][b y="2"]`))
		Expect(m.Message).To(Equal("tail"))
	})

	It("strips a leading BOM from the message", func() {
		m, err := Parse([]byte("<134>1 - h a 1 - - \xef\xbb\xbfutf8 body"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Message).To(Equal("utf8 body"))
	})

	It("reads an RFC3164 line", func() {
		m, err := Parse([]byte("<34>Aug 14 10:11:12 myhost myapp[99]: something failed"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Version).To(Equal(0))
		Expect(m.Severity).To(Equal(SeverityCritical))
		Expect(m.Hostname).To(Equal("myhost"))
		Expect(m.AppName).To(Equal("myapp"))
		Expect(m.ProcID).To(Equal("99"))
		Expect(m.Message).To(Equal("something failed"))
		Expect(m.Timestamp.Month()).To(Equal(time.August))
		Expect(m.Timestamp.Day()).To(Equal(14))
	})

	It("dates an RFC3164 stamp ahead of now in the previous year", func() {
		DeferCleanup(func() { now = time.Now })
		now = func() time.Time { return time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC) }

		m, err := Parse([]byte("<34>Dec 31 23:00:00 myhost myapp: from last year"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Timestamp).To(Equal(time.Date(2025, 12, 31, 23, 0, 0, 0, time.UTC)))

		m, err = Parse([]byte("<34>Mar  1 12:00:00 myhost myapp: skewed clock"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Timestamp.Year()).To(Equal(2026))
	})

	It("reads an RFC3164 line with no pid", func() {
		m, err := Parse([]byte("<34>Aug  4 10:11:12 myhost myapp: no pid here"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.AppName).To(Equal("myapp"))
		Expect(m.ProcID).To(BeEmpty())
		Expect(m.Message).To(Equal("no pid here"))
	})

	It("tolerates a trailing newline", func() {
		m, err := Parse([]byte("<134>1 - h a 1 - - body\n"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Message).To(Equal("body"))
	})

	It("accepts the lowest and highest priority", func() {
		for line, pri := range map[string]int{"<0>1 - h a 1 - - x": 0, "<191>1 - h a 1 - - x": 191} {
			m, err := Parse([]byte(line))
			Expect(err).NotTo(HaveOccurred(), line)
			Expect(m.Priority).To(Equal(pri))
		}
	})

	It("reads an RFC3164 line that ends after the timestamp", func() {
		m, err := Parse([]byte("<34>Aug 14 10:11:12"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Timestamp.Day()).To(Equal(14))
		Expect(m.Message).To(BeEmpty())
	})

	It("reads a bare version digit as an RFC3164 hostname", func() {
		m, err := Parse([]byte("<13>1"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.Hostname).To(Equal("1"))
	})

	It("needs a name before the colon or bracket of an RFC3164 tag", func() {
		m, err := Parse([]byte("<34>Aug 14 10:11:12 myhost :no tag"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.AppName).To(BeEmpty())
		Expect(m.Message).To(Equal(":no tag"))

		m, err = Parse([]byte("<34>Aug 14 10:11:12 myhost [7]: no app"))
		Expect(err).NotTo(HaveOccurred())
		Expect(m.AppName).To(Equal("[7]"))
		Expect(m.ProcID).To(BeEmpty())
	})

	DescribeTable("rejects malformed input",
		func(line string) {
			_, err := Parse([]byte(line))
			Expect(err).To(HaveOccurred())
		},
		Entry("no priority", "plain text"),
		Entry("unterminated priority", "<134 1 - - - - - - x"),
		Entry("priority out of range", "<999>1 - - - - - - x"),
		Entry("priority just above range", "<192>1 - - - - - - x"),
		Entry("empty priority", "<>1 - - - - - - x"),
		Entry("non-numeric priority", "<abc>1 - - - - - - x"),
		Entry("unterminated structured data", `<134>1 - h a 1 - [x k="v"`),
		Entry("bad 5424 timestamp", "<134>1 not-a-time h a 1 - x"),
	)
})

var _ = Describe("Receiver", func() {
	It("requires an address and a handler", func() {
		_, err := NewReceiver(ReceiverOptions{Handler: func(context.Context, Message) {}})
		Expect(err).To(MatchError(ContainSubstring("address is required")))

		_, err = NewReceiver(ReceiverOptions{Address: "tcp://127.0.0.1:0"})
		Expect(err).To(MatchError(ContainSubstring("handler is required")))
	})

	Context("over mTLS", func() {
		pki := newTestPKI()
		sender := "sender"
		start := func() (*Receiver, *collector, context.CancelFunc) {
			return startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) {
				o.TLS = pki.server("receiver", sender)
			})
		}
		dial := func(recv *Receiver, id string) (*tls.Conn, error) {
			cfg := pki.client(id, "receiver")
			conn, err := tls.Dial("tcp", recv.Addr().String(), cfg)
			if err == nil {
				err = conn.Handshake()
			}
			return conn, err
		}

		It("accepts frames from the allowed peer", func() {
			recv, got, stop := start()
			defer stop()

			conn, err := dial(recv, sender)
			Expect(err).NotTo(HaveOccurred())
			defer conn.Close()

			line := "<134>1 - h a 1 - - secured"
			_, err = fmt.Fprintf(conn, "%d %s", len(line), line)
			Expect(err).NotTo(HaveOccurred())
			Eventually(got.all).Should(HaveLen(1))
			Expect(got.all()[0].Message).To(Equal("secured"))
		})

		It("closes a connection that never completes the handshake", func() {
			recv, _, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) {
				o.TLS = pki.server("receiver", sender)
				o.HandshakeTimeout = 100 * time.Millisecond
			})
			defer stop()

			conn, err := net.Dial("tcp", recv.Addr().String())
			Expect(err).NotTo(HaveOccurred())
			defer conn.Close()
			Expect(conn.SetReadDeadline(time.Now().Add(3 * time.Second))).To(Succeed())
			_, err = conn.Read(make([]byte, 1))
			Expect(err).To(MatchError(io.EOF))
		})

		It("drops frames from any other peer", func() {
			recv, got, stop := start()
			defer stop()

			conn, err := dial(recv, "intruder")
			if err == nil {
				line := "<134>1 - h a 1 - - intruder"
				_, _ = fmt.Fprintf(conn, "%d %s", len(line), line)
				_, err = conn.Read(make([]byte, 1))
				_ = conn.Close()
			}
			Expect(err).To(HaveOccurred())
			Consistently(got.all, 200*time.Millisecond).Should(BeEmpty())
		})
	})

	It("holds connections beyond MaxConns until one closes", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) { o.MaxConns = 1 })
		defer stop()

		send := func(conn net.Conn, msg string) {
			line := "<134>1 - h a 1 - - " + msg
			_, err := fmt.Fprintf(conn, "%d %s", len(line), line)
			Expect(err).NotTo(HaveOccurred())
		}
		first, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		send(first, "first")
		Eventually(got.all).Should(HaveLen(1))

		second, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer second.Close()
		send(second, "second")
		Consistently(got.all, 200*time.Millisecond).Should(HaveLen(1))

		_ = first.Close()
		Eventually(got.all).Should(HaveLen(2))
	})

	It("frees the slot of a client that stays silent past IdleTimeout", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.MaxConns = 1
			o.IdleTimeout = 100 * time.Millisecond
		})
		defer stop()

		silent, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer silent.Close()
		time.Sleep(20 * time.Millisecond)

		talker, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer talker.Close()
		_, err = io.WriteString(talker, "<134>1 - h a 1 - - waited\n")
		Expect(err).NotTo(HaveOccurred())
		Eventually(got.all, 2*time.Second).Should(HaveLen(1))
	})

	DescribeTable("labels received messages with the socket network",
		func(scheme string) {
			meter, sum := newMetrics()
			received, err := meter.Int64Counter("syslog.received")
			Expect(err).NotTo(HaveOccurred())
			path := filepath.Join(GinkgoT().TempDir(), "in.sock")
			_, got, stop := startReceiver(scheme+"://"+path, func(o *ReceiverOptions) { o.Received = received })
			defer stop()

			conn, err := net.Dial(scheme, path)
			Expect(err).NotTo(HaveOccurred())
			defer conn.Close()
			_, err = io.WriteString(conn, "<134>1 - h a 1 - - local\n")
			Expect(err).NotTo(HaveOccurred())
			Eventually(got.all).Should(HaveLen(1))
			Expect(sum("syslog.received", attribute.String(AttrTransport, scheme))).To(Equal(int64(1)))
		},
		Entry("unix", "unix"),
		Entry("unixgram", "unixgram"),
	)

	It("accepts octet-counted frames over tcp", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer conn.Close()

		line := "<134>1 - h a 1 - - counted"
		_, err = fmt.Fprintf(conn, "%d %s", len(line), line)
		Expect(err).NotTo(HaveOccurred())

		Eventually(got.all).Should(HaveLen(1))
		Expect(got.all()[0].Message).To(Equal("counted"))
	})

	It("counts the connections it holds open", func() {
		reader := sdkmetric.NewManualReader()
		conns, err := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test").
			Int64UpDownCounter("syslog.connections")
		Expect(err).NotTo(HaveOccurred())
		open := func() int64 {
			var rm metricdata.ResourceMetrics
			Expect(reader.Collect(context.Background(), &rm)).To(Succeed())
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					if sum, ok := m.Data.(metricdata.Sum[int64]); ok && m.Name == "syslog.connections" {
						return sum.DataPoints[0].Value
					}
				}
			}
			return -1
		}
		recv, got, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) { o.Connections = conns })
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		_, err = io.WriteString(conn, "<134>1 - h a 1 - - hi\n")
		Expect(err).NotTo(HaveOccurred())
		Eventually(got.all).Should(HaveLen(1))
		Expect(open()).To(Equal(int64(1)))

		Expect(conn.Close()).To(Succeed())
		Eventually(open).Should(Equal(int64(0)))
	})

	It("accepts newline-delimited frames over tcp", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer conn.Close()

		_, err = io.WriteString(conn, "<134>1 - h a 1 - - first\n<134>1 - h a 1 - - second\n")
		Expect(err).NotTo(HaveOccurred())

		Eventually(got.all).Should(HaveLen(2))
		Expect(got.all()[0].Message).To(Equal("first"))
		Expect(got.all()[1].Message).To(Equal("second"))
	})

	It("accepts datagrams over udp", func() {
		recv, got, stop := startReceiver("udp://127.0.0.1:0")
		defer stop()

		conn, err := net.Dial("udp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer conn.Close()

		_, err = io.WriteString(conn, "<134>1 - h a 1 - - datagram")
		Expect(err).NotTo(HaveOccurred())

		Eventually(got.all).Should(HaveLen(1))
		Expect(got.all()[0].Message).To(Equal("datagram"))
	})

	It("reports an unparseable frame without dropping the connection state", func() {
		var invalid []error
		var mu sync.Mutex
		recv, got, stop := startReceiver("udp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.OnInvalid = func(err error, _ []byte) {
				mu.Lock()
				defer mu.Unlock()
				invalid = append(invalid, err)
			}
		})
		defer stop()

		conn, err := net.Dial("udp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer conn.Close()

		_, err = io.WriteString(conn, "this is not syslog")
		Expect(err).NotTo(HaveOccurred())

		Eventually(func() int {
			mu.Lock()
			defer mu.Unlock()
			return len(invalid)
		}).Should(Equal(1))
		Expect(got.all()).To(BeEmpty())
	})

	It("refuses a counted frame larger than the limit", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.MaxMessageSize = 64
		})
		defer stop()

		conn, err := net.Dial("tcp", recv.Addr().String())
		Expect(err).NotTo(HaveOccurred())
		defer conn.Close()

		_, err = io.WriteString(conn, "100000 <134>1 - h a 1 - - too big")
		Expect(err).NotTo(HaveOccurred())

		Consistently(got.all, 200*time.Millisecond).Should(BeEmpty())
	})

	Context("when Accept fails", func() {
		var lis *scriptedListener
		BeforeEach(func() {
			inner, err := net.Listen("tcp", "127.0.0.1:0")
			Expect(err).NotTo(HaveOccurred())
			lis = &scriptedListener{Listener: inner, errs: make(chan error, 8)}
		})

		It("retries a temporary error", func() {
			lis.errs <- syscall.EMFILE
			lis.errs <- syscall.EMFILE
			recv, got, stop := startReceiver("", func(o *ReceiverOptions) { o.Listener = lis })
			defer stop()

			conn, err := net.Dial("tcp", recv.Addr().String())
			Expect(err).NotTo(HaveOccurred())
			defer conn.Close()
			_, err = io.WriteString(conn, "<134>1 - h a 1 - - after retry\n")
			Expect(err).NotTo(HaveOccurred())
			Eventually(got.all).Should(HaveLen(1))
		})

		It("returns a fatal error without waiting on open connections", func() {
			recv, err := NewReceiver(ReceiverOptions{Listener: lis, Handler: func(context.Context, Message) {}})
			Expect(err).NotTo(HaveOccurred())
			done := make(chan error, 1)
			go func() { done <- recv.Run(context.Background()) }()
			Eventually(recv.Addr).ShouldNot(BeNil())

			conn, err := net.Dial("tcp", recv.Addr().String())
			Expect(err).NotTo(HaveOccurred())
			defer conn.Close()
			time.Sleep(100 * time.Millisecond)
			lis.errs <- fmt.Errorf("listener broke")
			wake, err := net.Dial("tcp", recv.Addr().String())
			Expect(err).NotTo(HaveOccurred())
			defer wake.Close()
			Eventually(done, 2*time.Second).Should(Receive(MatchError("listener broke")))
		})
	})

	It("stops cleanly when the context is cancelled", func() {
		_, _, stop := startReceiver("tcp://127.0.0.1:0")
		stop()
	})
})

var _ = Describe("Relay", func() {
	newRelay := func(target Target, opts ...func(*RelayOptions)) *Relay {
		o := RelayOptions{AppName: "test", Stdout: io.Discard}
		for _, fn := range opts {
			fn(&o)
		}
		r := NewRelay(o)
		r.SetTargets([]Target{target})
		return r
	}

	targetFor := func(addr net.Addr, protocol string) Target {
		return Target(strings.ToLower(protocol) + "://" + addr.String())
	}

	It("delivers a record over mTLS to a TLS receiver", func() {
		pki := newTestPKI()
		recv, got, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) {
			o.TLS = pki.server("receiver", "sender")
		})
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "tcp"), func(o *RelayOptions) {
			o.TLS = pki.client("sender", "receiver")
		})
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "PROTECT over tls")
		Eventually(got.all).Should(HaveLen(1))
		Expect(got.all()[0].Message).To(Equal("PROTECT over tls"))
	})

	It("delivers a record to a tcp target that the receiver can parse", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "PROTECT strategy=ssn")

		Eventually(got.all).Should(HaveLen(1))
		m := got.all()[0]
		Expect(m.Message).To(Equal("PROTECT strategy=ssn"))
		Expect(m.AppName).To(Equal("test"))
		Expect(m.Severity).To(Equal(SeverityInfo))
		Expect(m.Facility).To(Equal(FacilityLocal0))
		Expect(m.Data).To(Equal(`[meta sequenceId="1"]`))
	})

	It("delivers a record to a udp target", func() {
		recv, got, stop := startReceiver("udp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "UDP"))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityAudit, SeverityWarning, "over udp")

		Eventually(got.all).Should(HaveLen(1))
		Expect(got.all()[0].Message).To(Equal("over udp"))
	})

	It("numbers records in sequence", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		for i := range 3 {
			relay.Record(FacilityLocal0, SeverityInfo, fmt.Sprintf("record-%d", i))
		}

		Eventually(got.all).Should(HaveLen(3))
		for i, m := range got.all() {
			Expect(m.Message).To(Equal(fmt.Sprintf("record-%d", i)))
			Expect(m.Data).To(Equal(fmt.Sprintf(`[meta sequenceId="%d"]`, i+1)))
		}
	})

	It("writes the rfc5424 form to stdout by default", func() {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out})
		defer relay.Shutdown(time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "to stdout")
		Eventually(out.String).Should(ContainSubstring("<134>1 "))
		Expect(out.String()).To(ContainSubstring("to stdout"))
	})

	It("writes the bsd form to stdout when asked", func() {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out, StdoutBSD: true})
		defer relay.Shutdown(time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "bsd style")
		Eventually(out.String).Should(ContainSubstring("test["))
		Expect(out.String()).NotTo(ContainSubstring("<134>1 "))
	})

	It("truncates a record beyond the maximum size", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"), func(o *RelayOptions) {
			o.MaxMessageSize = 128
		})
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 500))

		Eventually(got.all).Should(HaveLen(1))
		Expect(len(got.all()[0].Message)).To(BeNumerically("<", 500))
	})

	It("truncates a record to a frame the receiver of the same limit accepts", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0", func(o *ReceiverOptions) { o.MaxMessageSize = 128 })
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"), func(o *RelayOptions) { o.MaxMessageSize = 128 })
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 500))
		Eventually(got.all).Should(HaveLen(1))
	})

	It("cuts a record at the maximum size back to a whole rune", func() {
		Expect(truncate([]byte("a\xc3"))).To(Equal([]byte("a")))
	})

	It("drops on a full queue by default rather than blocking", func() {
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard, QueueDepth: 1})
		defer relay.Shutdown(time.Second)

		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 500 {
				relay.Record(FacilityLocal0, SeverityInfo, "flood")
			}
		}()
		Eventually(done, 5*time.Second).Should(BeClosed())
	})

	It("applies backpressure instead of dropping when asked to block", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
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
		Eventually(got.all, 10*time.Second).Should(HaveLen(n))
	})

	It("drains queued records on shutdown", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		for i := range 20 {
			relay.Record(FacilityLocal0, SeverityInfo, fmt.Sprintf("pending-%d", i))
		}
		relay.Shutdown(5 * time.Second)

		Eventually(got.all, 5*time.Second).Should(HaveLen(20))
	})

	It("counts a record as dropped once it is closing", func() {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out})
		relay.Shutdown(time.Second)

		before := out.String()
		relay.Record(FacilityLocal0, SeverityInfo, "after shutdown")
		Consistently(out.String, 100*time.Millisecond).Should(Equal(before))
	})

	It("starts no target after Shutdown", func() {
		relay := NewRelay(RelayOptions{AppName: "test"})
		relay.Shutdown(time.Second)
		relay.SetTargets([]Target{"tcp://127.0.0.1:1"})
		relay.mu.Lock()
		defer relay.mu.Unlock()
		Expect(relay.conns).To(BeEmpty())
	})

	It("counts the records queued for a removed target as dropped", func() {
		dead, err := net.Listen("tcp", "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
		Expect(dead.Close()).To(Succeed())
		meter, sum := newMetrics()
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
		Eventually(func() int64 {
			return sum("syslog.dropped", attribute.String(AttrErrorType, DropTargetRemoved))
		}).Should(Equal(int64(3)))
	})

	It("accounts for every record recorded during Shutdown", func() {
		recv, _, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()
		for range 20 {
			meter, sum := newMetrics()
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
			Expect(sum("syslog.forwarded") + sum("syslog.dropped")).To(Equal(int64(400)))
		}
	})

	It("replaces targets without disturbing the survivors", func() {
		first, gotFirst, stopFirst := startReceiver("tcp://127.0.0.1:0")
		defer stopFirst()
		second, gotSecond, stopSecond := startReceiver("tcp://127.0.0.1:0")
		defer stopSecond()

		relay := newRelay(targetFor(first.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, "to first")
		Eventually(gotFirst.all).Should(HaveLen(1))

		relay.SetTargets([]Target{targetFor(second.Addr(), "TCP")})
		relay.Record(FacilityLocal0, SeverityInfo, "to second")

		Eventually(gotSecond.all).Should(HaveLen(1))
		Expect(gotSecond.all()[0].Message).To(Equal("to second"))
		Consistently(gotFirst.all, 200*time.Millisecond).Should(HaveLen(1))
	})

	It("forwards a parsed message without restamping its origin", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		origin, err := Parse([]byte(`<134>1 2024-03-01T04:05:06.000Z grpcpn-0 grpcpn 42 audit [meta ref="7"] PROTECT strategy=ssn`))
		Expect(err).NotTo(HaveOccurred())
		relay.Forward(origin)

		Eventually(got.all).Should(HaveLen(1))
		forwarded := got.all()[0]
		Expect(forwarded.Data).To(Equal(`[meta sequenceId="1" ref="7"]`))
		forwarded.Data = origin.Data
		Expect(forwarded).To(Equal(origin))
	})

	It("stamps the sequence where syslog-ng puts it", func() {
		recv, got, stop := startReceiver("tcp://127.0.0.1:0")
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "TCP"))
		defer relay.Shutdown(2 * time.Second)

		for _, data := range []string{"", `[other x="1"]`, `[meta ref="7"][other x="1"]`} {
			m, err := Parse([]byte(`<134>1 2024-03-01T04:05:06.000Z h app 42 mid ` + orNil(data) + ` body`))
			Expect(err).NotTo(HaveOccurred())
			relay.Forward(m)
		}

		Eventually(got.all).Should(HaveLen(3))
		Expect(got.all()[0].Data).To(Equal(`[meta sequenceId="1"]`))
		Expect(got.all()[1].Data).To(Equal(`[other x="1"][meta sequenceId="2"]`))
		Expect(got.all()[2].Data).To(Equal(`[meta sequenceId="3" ref="7"][other x="1"]`))
	})

	DescribeTable("stamps the sequence into the meta element",
		func(data, want string) {
			Expect(withSequence(data, 9)).To(Equal(want))
		},
		Entry("no data", "", `[meta sequenceId="9"]`),
		Entry("empty meta", `[meta]`, `[meta sequenceId="9"]`),
		Entry("meta after another element", `[a x="1"][meta ref="7"]`, `[a x="1"][meta sequenceId="9" ref="7"]`),
		Entry("meta text inside a quoted value", `[x k="a][meta y"]`, `[x k="a][meta y"][meta sequenceId="9"]`),
		Entry("escaped quote before meta text", `[x k="a\"][meta y"]`, `[x k="a\"][meta y"][meta sequenceId="9"]`),
		Entry("existing sequence first", `[meta sequenceId="5" ref="7"]`, `[meta sequenceId="9" ref="7"]`),
		Entry("existing sequence last", `[meta ref="7" sequenceId="5"]`, `[meta sequenceId="9" ref="7"]`),
		Entry("quoted space in meta", `[meta ref="a b"]`, `[meta sequenceId="9" ref="a b"]`),
	)

	It("writes a forwarded message to stdout unchanged", func() {
		out := &syncWriter{}
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: out})
		defer relay.Shutdown(time.Second)

		origin, err := Parse([]byte(`<134>1 2024-03-01T04:05:06.000Z grpcpn-0 grpcpn 42 - - forwarded body`))
		Expect(err).NotTo(HaveOccurred())
		relay.Forward(origin)

		Eventually(out.String).Should(ContainSubstring("forwarded body"))
		Expect(out.String()).To(ContainSubstring("grpcpn-0 grpcpn 42"))
		Expect(out.String()).To(ContainSubstring(`[meta sequenceId="1"]`))
	})

	It("resends a record the peer refuses after closing an idle connection", func() {
		path := filepath.Join(GinkgoT().TempDir(), "cycling.sock")
		listener, err := net.Listen("unix", path)
		Expect(err).NotTo(HaveOccurred())
		defer listener.Close()

		lines := make(chan string, 8)
		go func() {
			defer GinkgoRecover()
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
		Eventually(lines).Should(Receive(ContainSubstring("before the close")))

		relay.Record(FacilityLocal0, SeverityInfo, "after the close")
		Eventually(lines, 5*time.Second).Should(Receive(ContainSubstring("after the close")))
	})

	It("caps a udp record at the datagram limit", func() {
		recv, got, stop := startReceiver("udp://127.0.0.1:0", func(o *ReceiverOptions) { o.MaxMessageSize = 1 << 20 })
		defer stop()

		relay := newRelay(targetFor(recv.Addr(), "udp"), func(o *RelayOptions) { o.MaxMessageSize = 1 << 20 })
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 70000))
		Eventually(got.all).Should(HaveLen(1))
		Expect(len(got.all()[0].Message)).To(BeNumerically("<", 65507))
	})

	It("drops a record the target can never take and moves on", func() {
		path := filepath.Join(GinkgoT().TempDir(), "gram.sock")
		_, got, stop := startReceiver("unixgram://"+path, func(o *ReceiverOptions) { o.MaxMessageSize = 1 << 20 })
		defer stop()
		meter, sum := newMetrics()

		relay := newRelay(Target("unixgram://"+path), func(o *RelayOptions) {
			o.MaxMessageSize = 1 << 20
			o.FailureCooldown = time.Minute
			o.Meter = meter
		})
		defer relay.Shutdown(2 * time.Second)

		relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 512<<10))
		relay.Record(FacilityLocal0, SeverityInfo, "small")
		Eventually(got.all).Should(ContainElement(HaveField("Message", "small")))
		Expect(sum("syslog.dropped", attribute.String(AttrErrorType, DropSendFailed))).To(Equal(int64(1)))
	})

	It("octet-counts frames on a unix stream target", func() {
		path := filepath.Join(GinkgoT().TempDir(), "egress.sock")
		listener, err := net.Listen("unix", path)
		Expect(err).NotTo(HaveOccurred())
		defer listener.Close()

		frames := make(chan string, 1)
		go func() {
			defer GinkgoRecover()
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

		var frame string
		Eventually(frames).Should(Receive(&frame))
		count, body, ok := strings.Cut(frame, " ")
		Expect(ok).To(BeTrue())
		Expect(strconv.Atoi(count)).To(Equal(len(body)))
		Expect(body).To(ContainSubstring("over a socket"))
	})
})

var _ = Describe("RelayOptions timings", func() {
	type timing struct {
		field    func(*RelayOptions) *time.Duration
		fallback time.Duration
	}
	timings := map[string]timing{
		"dial":     {func(o *RelayOptions) *time.Duration { return &o.DialTimeout }, DefaultDialTimeout},
		"cooldown": {func(o *RelayOptions) *time.Duration { return &o.FailureCooldown }, DefaultFailureCooldown},
		"log":      {func(o *RelayOptions) *time.Duration { return &o.LogInterval }, DefaultLogInterval},
		"age":      {func(o *RelayOptions) *time.Duration { return &o.MaxConnAge }, DefaultMaxConnAge},
		"write":    {func(o *RelayOptions) *time.Duration { return &o.WriteTimeout }, DefaultWriteTimeout},
	}

	It("keeps the defaults", func() {
		Expect(DefaultDialTimeout).To(Equal(2 * time.Second))
		Expect(DefaultFailureCooldown).To(Equal(time.Second))
		Expect(DefaultLogInterval).To(Equal(30 * time.Second))
		Expect(DefaultMaxConnAge).To(Equal(20 * time.Second))
		Expect(DefaultWriteTimeout).To(Equal(10 * time.Second))
	})

	for name, t := range timings {
		It("resolves the "+name+" timing as field, then default", func() {
			o := RelayOptions{}
			o.applyDefaults()
			Expect(*t.field(&o)).To(Equal(t.fallback))

			o = RelayOptions{}
			*t.field(&o) = 7 * time.Second
			o.applyDefaults()
			Expect(*t.field(&o)).To(Equal(7 * time.Second))
		})
	}

	It("redials a target once the connection is older than MaxConnAge", func() {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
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
		Eventually(accepted.Load).Should(BeEquivalentTo(1))
		relay.Record(FacilityLocal0, SeverityInfo, "young")
		Consistently(accepted.Load, "5ms").Should(BeEquivalentTo(1))
		time.Sleep(30 * time.Millisecond)
		relay.Record(FacilityLocal0, SeverityInfo, "old")
		Eventually(accepted.Load).Should(BeEquivalentTo(2))
	})

	Context("with a peer that stops reading", func() {
		var (
			lis      net.Listener
			accepted atomic.Int32
		)
		BeforeEach(func() {
			var err error
			lis, err = net.Listen("tcp", "127.0.0.1:0")
			Expect(err).NotTo(HaveOccurred())
			accepted.Store(0)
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
			DeferCleanup(func() { _ = lis.Close() })
		})
		flood := func(relay *Relay) {
			for range 400 {
				relay.Record(FacilityLocal0, SeverityInfo, strings.Repeat("x", 60000))
			}
		}

		It("redials once a write outlasts WriteTimeout", func() {
			relay := NewRelay(RelayOptions{AppName: "test", WriteTimeout: 100 * time.Millisecond,
				FailureCooldown: 10 * time.Millisecond})
			relay.SetTargets([]Target{Target("tcp://" + lis.Addr().String())})
			defer relay.Shutdown(time.Second)
			flood(relay)
			Eventually(accepted.Load, 5*time.Second).Should(BeNumerically(">=", 2))
		})

		It("removes the target without waiting on the write", func() {
			relay := NewRelay(RelayOptions{AppName: "test"})
			relay.SetTargets([]Target{Target("tcp://" + lis.Addr().String())})
			defer relay.Shutdown(time.Second)
			flood(relay)
			Eventually(accepted.Load).Should(BeEquivalentTo(1))
			time.Sleep(200 * time.Millisecond)

			done := make(chan struct{})
			go func() {
				defer close(done)
				relay.SetTargets(nil)
			}()
			Eventually(done, 2*time.Second).Should(BeClosed())
		})
	})

	It("keeps a failed record and resends it once the target is back", func() {
		dead, err := net.Listen("tcp", "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
		addr := dead.Addr().String()
		Expect(dead.Close()).To(Succeed())
		relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard, FailureCooldown: 10 * time.Millisecond})
		relay.SetTargets([]Target{Target("tcp://" + addr)})
		defer relay.Shutdown(time.Second)
		relay.Record(FacilityLocal0, SeverityInfo, "held")
		time.Sleep(50 * time.Millisecond)

		_, got, stop := startReceiver("tcp://" + addr)
		defer stop()
		relay.Record(FacilityLocal0, SeverityInfo, "next")
		Eventually(got.all, "500ms").Should(SatisfyAll(
			ContainElement(HaveField("Message", "held")), ContainElement(HaveField("Message", "next"))))
	})

	DescribeTable("keeps delivering to a working target beside a broken one",
		func(broken func() Target) {
			recv, got, stop := startReceiver("tcp://127.0.0.1:0")
			defer stop()
			relay := NewRelay(RelayOptions{AppName: "test", Stdout: io.Discard})
			relay.SetTargets([]Target{broken(), Target("tcp://" + recv.Addr().String())})
			defer relay.Shutdown(time.Second)

			relay.Record(FacilityLocal0, SeverityInfo, "first")
			relay.Record(FacilityLocal0, SeverityInfo, "second")
			Eventually(got.all).Should(SatisfyAll(
				ContainElement(HaveField("Message", "first")), ContainElement(HaveField("Message", "second"))))
		},
		Entry("when the first target refuses connections", func() Target {
			dead, err := net.Listen("tcp", "127.0.0.1:0")
			Expect(err).NotTo(HaveOccurred())
			Expect(dead.Close()).To(Succeed())
			return Target("tcp://" + dead.Addr().String())
		}),
		Entry("when the first target's host does not resolve", func() Target {
			return Target("tcp://syslog.invalid:514")
		}),
	)
})

var _ = Describe("readFrame", func() {
	read := func(s string, max int) ([]byte, error) {
		return readFrame(bufio.NewReader(strings.NewReader(s)), max)
	}

	It("reads a counted frame of exactly the stated length", func() {
		frame, err := read("5 abcdeleftover", 64)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(frame)).To(Equal("abcde"))
	})

	It("reads a line frame up to the newline", func() {
		frame, err := read("<13>hello\nnext", 64)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(frame)).To(Equal("<13>hello\n"))
	})

	It("returns a trailing unterminated line at EOF", func() {
		frame, err := read("<13>no newline", 64)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(frame)).To(Equal("<13>no newline"))
	})

	It("reads counted and line frames of exactly the limit", func() {
		frame, err := read("16 "+strings.Repeat("x", 16), 16)
		Expect(err).NotTo(HaveOccurred())
		Expect(frame).To(HaveLen(16))

		frame, err = read(strings.Repeat("x", 15)+"\n", 16)
		Expect(err).NotTo(HaveOccurred())
		Expect(frame).To(HaveLen(16))
	})

	It("rejects a counted frame over the limit", func() {
		_, err := read("100 abc", 16)
		Expect(err).To(MatchError(ContainSubstring("exceeds 16")))
	})

	It("rejects a line frame over the limit", func() {
		_, err := read(strings.Repeat("x", 100)+"\n", 16)
		Expect(err).To(MatchError(ContainSubstring("exceeds 16")))
	})

	It("rejects an over-long octet count", func() {
		_, err := read("12345678901 x", 64)
		Expect(err).To(MatchError(ContainSubstring("octet count too long")))
	})
})

var _ = Describe("Message.Marshal", func() {
	It("round-trips an RFC5424 line through Parse", func() {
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
		Expect(err).NotTo(HaveOccurred())
		Expect(got.Facility).To(Equal(want.Facility))
		Expect(got.Severity).To(Equal(want.Severity))
		Expect(got.Timestamp).To(Equal(want.Timestamp))
		Expect(got.Hostname).To(Equal(want.Hostname))
		Expect(got.AppName).To(Equal(want.AppName))
		Expect(got.ProcID).To(Equal(want.ProcID))
		Expect(got.Data).To(Equal(want.Data))
		Expect(got.Message).To(Equal(want.Message))
	})

	It("writes a nil value for every absent field", func() {
		line := string(Message{Severity: SeverityInfo, Message: "x"}.Marshal())
		Expect(line).To(ContainSubstring("- - - - "))
	})

	It("writes a nil value for an absent timestamp", func() {
		Expect(string(Message{Priority: 13, Message: "x"}.Marshal())).To(Equal("<13>1 - - - - - - x"))
	})

	It("re-marshals a parsed line byte for byte", func() {
		for _, line := range []string{
			`<134>1 2024-03-01T04:05:06.000Z h a 1 - - x`,
			`<134>1 2024-03-01T04:05:06.123Z h a 1 - [m k="v"] x`,
			`<134>1 2024-03-01T04:05:06.123456+02:00 h a 1 - - x`,
			`<134>1 2024-03-01T04:05:06.000-07:30 h a 1 m - x`,
			`<134>1 - h a 1 - - x`,
		} {
			m, err := Parse([]byte(line))
			Expect(err).NotTo(HaveOccurred())
			Expect(string(m.Marshal())).To(Equal(line))
		}
	})

	It("derives the priority from facility and severity", func() {
		Expect(string(Message{Facility: FacilityAudit, Severity: SeverityError}.Marshal())).
			To(HavePrefix("<107>1 "))
	})

	It("keeps an explicit priority", func() {
		Expect(string(Message{Priority: 13}.Marshal())).To(HavePrefix("<13>1 "))
	})
})
