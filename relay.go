package syslogrelay

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
)

// OverflowPolicy picks what Relay does when a queue is full.
type OverflowPolicy int

// DropOnFull drops the record at once; BlockOnFull waits up to FullTimeout for room.
const (
	DropOnFull OverflowPolicy = iota
	BlockOnFull
)

// Drop reasons, recorded as the error.type attribute of the dropped metric.
const (
	DropRelayClosing        = "relay_closing"
	DropRelayQueueFull      = "relay_queue_full"
	DropTargetQueueFull     = "target_queue_full"
	DropSendFailed          = "send_failed"
	DropShutdownUnreachable = "shutdown_unreachable"
	DropTargetRemoved       = "target_removed"
)

// Metric attribute keys for the relay counters.
const (
	AttrErrorType = "error.type"
	AttrTarget    = "target"
)

// Defaults that applyDefaults fills in for zero option values.
const (
	DefaultMaxMessageSize = 65536
	// Largest payload of one IPv4 udp datagram.
	maxUDPPayload      = 65507
	DefaultQueueDepth  = 4096
	DefaultFullTimeout = 5 * time.Second

	DefaultDialTimeout     = 2 * time.Second
	DefaultFailureCooldown = time.Second
	DefaultLogInterval     = 30 * time.Second
	DefaultMaxConnAge      = 20 * time.Second
	DefaultWriteTimeout    = 10 * time.Second
)

// RelayOptions configures a Relay; every field is optional.
type RelayOptions struct {
	// AppName is the APP-NAME of records from Record; empty means "syslog".
	AppName string
	// Logger defaults to slog.Default with an app attribute.
	Logger *slog.Logger
	// Stdout, when set, receives a copy of every record.
	Stdout io.Writer
	// StdoutBSD writes the Stdout copy in RFC 3164 form.
	StdoutBSD bool
	// QueueDepth sizes the relay queue and each target queue in records; zero means DefaultQueueDepth.
	QueueDepth int
	// MaxMessageSize caps a line in bytes, newline included; zero means DefaultMaxMessageSize.
	MaxMessageSize int
	OnFull         OverflowPolicy
	// FullTimeout bounds the wait of BlockOnFull; zero means DefaultFullTimeout.
	FullTimeout time.Duration
	// Meter creates the counters; nil records nothing.
	Meter metric.Meter
	// ForwardedMetric and DroppedMetric name the counters; empty means syslog.forwarded and syslog.dropped.
	ForwardedMetric string
	DroppedMetric   string
	// Bounds each target dial; zero means DefaultDialTimeout.
	DialTimeout time.Duration
	// Wraps every tcp target connection; unix and udp targets stay plain.
	TLS *tls.Config
	// Pause after a failed send; zero means DefaultFailureCooldown.
	FailureCooldown time.Duration
	// Gap between forwarding-failure warnings per target; zero means DefaultLogInterval.
	LogInterval time.Duration
	// Redials a target after this age, less up to a quarter of jitter, to spread load; zero means DefaultMaxConnAge.
	MaxConnAge time.Duration
	// Bounds each write to a target; zero means DefaultWriteTimeout.
	WriteTimeout time.Duration
}

type record struct {
	msg      Message
	seq      uint64
	verbatim bool
}

// Relay queues records and sends each one to every target.
type Relay struct {
	opts     RelayOptions
	logger   *slog.Logger
	hostname string
	pid      int

	queue    chan record
	shutdown chan struct{}
	stop     chan struct{}
	drained  chan struct{}
	closing  atomic.Bool
	// Shutdown takes it exclusively once closing is set, so no enqueue is still in flight when fanout drains.
	gate sync.RWMutex
	seq  atomic.Uint64

	mu    sync.Mutex
	conns map[Target]*conn

	forwarded metric.Int64Counter
	dropped   metric.Int64Counter
}

// NewRelay fills in defaults and starts the relay without targets.
func NewRelay(opts RelayOptions) *Relay {
	opts.applyDefaults()
	forwarded, _ := opts.Meter.Int64Counter(opts.ForwardedMetric,
		metric.WithDescription("Records forwarded to a remote syslog target"),
		metric.WithUnit("{record}"))
	dropped, _ := opts.Meter.Int64Counter(opts.DroppedMetric,
		metric.WithDescription("Records dropped before reaching a remote syslog target, by reason"),
		metric.WithUnit("{record}"))
	r := &Relay{
		opts:      opts,
		logger:    opts.Logger,
		hostname:  resolveHostname(),
		pid:       os.Getpid(),
		queue:     make(chan record, opts.QueueDepth),
		shutdown:  make(chan struct{}),
		stop:      make(chan struct{}),
		drained:   make(chan struct{}),
		conns:     map[Target]*conn{},
		forwarded: forwarded,
		dropped:   dropped,
	}
	go r.fanout()
	return r
}

// Record queues msg with the current time and this process's hostname, AppName and pid.
func (r *Relay) Record(facility, severity int, msg string) {
	r.enqueue(record{msg: Message{
		Facility:  facility,
		Severity:  severity,
		Timestamp: time.Now().UTC(),
		Hostname:  r.hostname,
		AppName:   r.opts.AppName,
		ProcID:    strconv.Itoa(r.pid),
		Message:   msg,
	}})
}

// Forward relays m as it arrived: its origin fields and structured data survive.
func (r *Relay) Forward(m Message) {
	r.enqueue(record{msg: m, verbatim: true})
}

func (r *Relay) enqueue(rec record) {
	r.gate.RLock()
	defer r.gate.RUnlock()
	if r.closing.Load() {
		r.drop(DropRelayClosing, nil, 1)
		return
	}
	rec.seq = r.seq.Add(1)
	if !offer(r, r.queue, rec) {
		r.drop(DropRelayQueueFull, nil, 1)
	}
}

// SetTargets replaces the targets; a kept target keeps its connection and queue.
func (r *Relay) SetTargets(targets []Target) {
	r.mu.Lock()
	if r.closing.Load() {
		r.mu.Unlock()
		return
	}
	next := make(map[Target]*conn, len(targets))
	for _, t := range targets {
		if _, ok := next[t]; ok {
			continue
		}
		if existing, ok := r.conns[t]; ok {
			next[t] = existing
			delete(r.conns, t)
			continue
		}
		next[t] = r.newConn(t)
		r.logger.Info("syslog relay: target added", "target", t.Address(), "protocol", t.Network())
	}
	stale := r.conns
	r.conns = next
	r.mu.Unlock()

	for t, c := range stale {
		c.abandon()
		r.logger.Info("syslog relay: target removed", "target", t.Address())
	}
}

// Shutdown stops new records and drains every queue until timeout; later calls do nothing.
func (r *Relay) Shutdown(timeout time.Duration) {
	if !r.closing.CompareAndSwap(false, true) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	close(r.shutdown)
	r.gate.Lock()
	close(r.stop)
	r.gate.Unlock()
	select {
	case <-r.drained:
	case <-ctx.Done():
		r.logger.Warn("syslog relay: drain timed out", "queued", len(r.queue))
	}

	r.mu.Lock()
	conns := r.conns
	r.conns = map[Target]*conn{}
	r.mu.Unlock()

	for _, c := range conns {
		close(c.flush)
	}
	for _, c := range conns {
		select {
		case <-c.done:
		case <-ctx.Done():
			r.logger.Warn("syslog relay: target drain timed out", "target", c.target.Address(), "queued", len(c.queue))
			c.cancel()
		}
	}
}

func (o *RelayOptions) applyDefaults() {
	if o.AppName == "" {
		o.AppName = "syslog"
	}
	if o.Logger == nil {
		o.Logger = slog.Default().With("app", o.AppName)
	}
	if o.QueueDepth <= 0 {
		o.QueueDepth = DefaultQueueDepth
	}
	if o.MaxMessageSize <= 0 {
		o.MaxMessageSize = DefaultMaxMessageSize
	}
	if o.FullTimeout <= 0 {
		o.FullTimeout = DefaultFullTimeout
	}
	if o.Meter == nil {
		o.Meter = noop.NewMeterProvider().Meter("")
	}
	if o.ForwardedMetric == "" {
		o.ForwardedMetric = "syslog.forwarded"
	}
	if o.DroppedMetric == "" {
		o.DroppedMetric = "syslog.dropped"
	}
	for _, d := range []struct {
		field    *time.Duration
		fallback time.Duration
	}{
		{&o.DialTimeout, DefaultDialTimeout},
		{&o.FailureCooldown, DefaultFailureCooldown},
		{&o.LogInterval, DefaultLogInterval},
		{&o.MaxConnAge, DefaultMaxConnAge},
		{&o.WriteTimeout, DefaultWriteTimeout},
	} {
		if *d.field <= 0 {
			*d.field = d.fallback
		}
	}
}

func resolveHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return nilValue
	}
	return h
}

func offer[T any](r *Relay, ch chan T, v T) bool {
	select {
	case ch <- v:
		return true
	default:
	}
	if r.opts.OnFull != BlockOnFull {
		return false
	}
	timer := time.NewTimer(r.opts.FullTimeout)
	defer timer.Stop()
	select {
	case ch <- v:
		return true
	case <-timer.C:
		return false
	case <-r.shutdown:
		return false
	}
}

func (r *Relay) line(rec record, limit int) []byte {
	m := rec.msg
	m.Data = withSequence(m.Data, rec.seq)
	return terminate(m.Marshal(), limit)
}

// Every record carries a sequence so a receiver spots a lost one; it leads the meta element, where syslog-ng puts it.
func withSequence(data string, seq uint64) string {
	id := `sequenceId="` + strconv.FormatUint(seq, 10) + `"`
	start, inMeta := -1, false
	var cuts []int
	walkStructuredData(data, func(i int) bool {
		switch data[i] {
		case '[':
			if start < 0 && (strings.HasPrefix(data[i:], "[meta ") || strings.HasPrefix(data[i:], "[meta]")) {
				start, inMeta = i+len("[meta"), true
			}
		case ' ', ']':
			if inMeta {
				cuts = append(cuts, i)
				inMeta = data[i] == ' '
			}
		}
		return true
	})
	if len(cuts) == 0 || data[cuts[len(cuts)-1]] != ']' {
		return data + "[meta " + id + "]"
	}
	var b strings.Builder
	b.WriteString(data[:start])
	b.WriteString(" " + id)
	for k := 1; k < len(cuts); k++ {
		if param := data[cuts[k-1]:cuts[k]]; !strings.HasPrefix(param, " sequenceId=") {
			b.WriteString(param)
		}
	}
	b.WriteString(data[cuts[len(cuts)-1]:])
	return b.String()
}

func (r *Relay) bsdLine(rec record) []byte {
	m := rec.msg
	return terminate(fmt.Appendf(nil, "%s %s %s[%s]: %s",
		m.Timestamp.UTC().Format("Jan _2 15:04:05"),
		orNil(m.Hostname), orNil(m.AppName), orNil(m.ProcID), m.Message), r.opts.MaxMessageSize)
}

func terminate(b []byte, limit int) []byte {
	// The newline counts towards the limit, so the frame fits a receiver with the same MaxMessageSize.
	if len(b) >= limit {
		b = truncate(b[:limit-1])
	}
	return append(b, '\n')
}

func truncate(b []byte) []byte {
	for len(b) > 0 {
		if r, size := utf8.DecodeLastRune(b); r == utf8.RuneError && size <= 1 {
			b = b[:len(b)-1]
			continue
		}
		break
	}
	return b
}

func (r *Relay) fanout() {
	defer close(r.drained)
	for {
		select {
		case rec := <-r.queue:
			r.emit(rec)
		case <-r.stop:
			for {
				select {
				case rec := <-r.queue:
					r.emit(rec)
				default:
					return
				}
			}
		}
	}
}

func (r *Relay) emit(rec record) {
	line := r.line(rec, r.opts.MaxMessageSize)
	if r.opts.Stdout != nil {
		stdoutLine := line
		if r.opts.StdoutBSD {
			stdoutLine = r.bsdLine(rec)
		}
		if _, err := r.opts.Stdout.Write(stdoutLine); err != nil {
			r.logger.Error("syslog relay: stdout write failed", "error", err)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		if !offer(r, c.queue, &rec) {
			r.drop(DropTargetQueueFull, &c.target, 1)
		}
	}
}

func (r *Relay) drop(reason string, target *Target, n int) {
	kv := []attribute.KeyValue{attribute.String(AttrErrorType, reason)}
	if target != nil {
		kv = append(kv, attribute.String(AttrTarget, target.Address()))
	}
	r.dropped.Add(context.Background(), int64(n), metric.WithAttributes(kv...))
}

type conn struct {
	target Target
	queue  chan *record
	cancel context.CancelFunc
	flush  chan struct{}
	done   chan struct{}

	tr      transport
	lastLog time.Time
}

// Carries records to one target; the relay owns queueing, retry and metrics, so a new protocol only adds one of these.
type transport interface {
	send(ctx context.Context, rec *record) error
	open() bool
	close()
}

type syslogTransport struct {
	target  Target
	r       *Relay
	net     net.Conn
	expires time.Time
}

func (r *Relay) newConn(t Target) *conn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &conn{
		target: t,
		queue:  make(chan *record, r.opts.QueueDepth),
		tr:     &syslogTransport{target: t, r: r},
		cancel: cancel,
		flush:  make(chan struct{}),
		done:   make(chan struct{}),
	}
	go c.run(ctx, r)
	return c
}

func (c *conn) abandon() {
	c.cancel()
	<-c.done
}

func (c *conn) run(ctx context.Context, r *Relay) {
	defer close(c.done)
	defer c.tr.close()
	var held *record
	defer func() {
		if ctx.Err() == nil {
			return
		}
		reason := DropTargetRemoved
		if r.closing.Load() {
			reason = DropShutdownUnreachable
		}
		n := len(c.queue)
		if held != nil {
			n++
		}
		if n > 0 {
			r.drop(reason, &c.target, n)
		}
	}()
	for {
		if held == nil {
			select {
			case <-ctx.Done():
				return
			case <-c.flush:
				c.drain(ctx, r, nil)
				return
			case held = <-c.queue:
			}
		}
		if err := c.deliver(ctx, r, held); err == nil || errors.Is(err, syscall.EMSGSIZE) {
			if err != nil {
				r.drop(DropSendFailed, &c.target, 1)
			}
			held = nil
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-c.flush:
			c.drain(ctx, r, held)
			return
		case <-time.After(r.opts.FailureCooldown):
		}
	}
}

func (c *conn) drain(ctx context.Context, r *Relay, held *record) {
	for {
		rec := held
		if rec == nil {
			select {
			case rec = <-c.queue:
			default:
				return
			}
		}
		held = nil
		if err := c.deliver(ctx, r, rec); err != nil {
			r.drop(DropSendFailed, &c.target, 1)
			if errors.Is(err, syscall.EMSGSIZE) {
				continue
			}
			if remaining := len(c.queue); remaining > 0 {
				r.drop(DropShutdownUnreachable, &c.target, remaining)
			}
			return
		}
	}
}

func (c *conn) deliver(ctx context.Context, r *Relay, rec *record) error {
	established := c.tr.open()
	err := c.tr.send(ctx, rec)
	// A peer that caps connection duration only surfaces the close at the next write; redial and resend.
	if err != nil && established {
		err = c.tr.send(ctx, rec)
	}
	if err != nil {
		c.logFailure(r, err)
		return err
	}
	r.forwarded.Add(ctx, 1, metric.WithAttributes(attribute.String(AttrTarget, c.target.Address())))
	return nil
}

func (c *syslogTransport) open() bool { return c.net != nil }

func (c *syslogTransport) close() {
	if c.net != nil {
		_ = c.net.Close()
		c.net = nil
	}
}

func (c *syslogTransport) send(ctx context.Context, rec *record) error {
	opts := &c.r.opts
	limit := opts.MaxMessageSize
	if c.target.Network() == "udp" {
		limit = min(limit, maxUDPPayload)
	}
	line := c.r.line(*rec, limit)
	if c.net != nil && time.Now().After(c.expires) {
		_ = c.net.Close()
		c.net = nil
	}
	if c.net == nil {
		var dialer interface {
			DialContext(context.Context, string, string) (net.Conn, error)
		} = &net.Dialer{Timeout: opts.DialTimeout}
		if opts.TLS != nil && c.target.Network() == "tcp" {
			dialer = &tls.Dialer{NetDialer: &net.Dialer{Timeout: opts.DialTimeout}, Config: opts.TLS}
		}
		nc, err := dialer.DialContext(ctx, c.target.Network(), c.target.Address())
		if err != nil {
			return err
		}
		c.net = nc
		c.expires = time.Now().Add(opts.MaxConnAge - rand.N(opts.MaxConnAge/4+1)) //nolint:gosec // jitter only
	}
	frame := line
	// A stream carries no message boundaries of its own, so it is octet-counted.
	switch c.target.Network() {
	case "tcp", "unix":
		frame = octetCounted(line)
	}
	nc := c.net
	_ = nc.SetWriteDeadline(time.Now().Add(opts.WriteTimeout))
	stop := context.AfterFunc(ctx, func() { _ = nc.SetWriteDeadline(time.Now()) })
	_, err := nc.Write(frame)
	stop()
	if err != nil {
		_ = c.net.Close()
		c.net = nil
		return err
	}
	return nil
}

func octetCounted(line []byte) []byte {
	prefix := strconv.Itoa(len(line)) + " "
	frame := make([]byte, 0, len(prefix)+len(line))
	return append(append(frame, prefix...), line...)
}

func (c *conn) logFailure(r *Relay, err error) {
	if time.Since(c.lastLog) < r.opts.LogInterval {
		return
	}
	c.lastLog = time.Now()
	r.logger.Warn("syslog relay: forwarding failed", "error", err, "target", c.target.Address(),
		"protocol", c.target.Network())
}
