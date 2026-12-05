package syslogrelay

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
)

const (
	// AttrTransport is the metric attribute that names the network a frame arrived on.
	AttrTransport = "transport"

	maxLengthDigits = 10

	// DefaultHandshakeTimeout is the HandshakeTimeout a Receiver uses when the option is zero.
	DefaultHandshakeTimeout = 10 * time.Second
	// DefaultIdleTimeout is the IdleTimeout a Receiver uses when the option is zero.
	DefaultIdleTimeout = 5 * time.Minute
)

// Accept errors that clear on their own, such as running out of file descriptors.
var retryAccept = []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED}

// ReceiverOptions configures a Receiver; Handler and one of Address, Listener or PacketConn are required.
type ReceiverOptions struct {
	// Address reads like a Target, except that a bare host:port means tcp.
	Address string
	// AppName labels the default logger; empty means "syslog".
	AppName string
	// TLS, when set, wraps every stream connection; it does not apply to packet sockets.
	TLS *tls.Config
	// MaxConns caps open stream connections; zero or less means no cap.
	MaxConns int
	// Logger defaults to slog.Default with an app attribute.
	Logger *slog.Logger
	// MaxMessageSize caps a frame in bytes; zero means DefaultMaxMessageSize.
	MaxMessageSize int
	Handler        func(context.Context, Message)
	// OnInvalid gets each rejected frame, nil for a broken stream; nil logs a warning instead.
	OnInvalid func(error, []byte)
	// Received, Invalid and Connections are optional; nil records nothing.
	Received    metric.Int64Counter
	Invalid     metric.Int64Counter
	Connections metric.Int64UpDownCounter
	// Listener or PacketConn, when set, replaces binding Address; Run closes it on return.
	Listener   net.Listener
	PacketConn net.PacketConn
	// Bounds the TLS handshake; zero means DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration
	// Closes a stream connection that sends no frame for this long; zero means DefaultIdleTimeout.
	IdleTimeout time.Duration
}

// Receiver listens for syslog frames and passes each parsed message to the handler.
type Receiver struct {
	opts   ReceiverOptions
	logger *slog.Logger

	addr     atomic.Value
	received metric.Int64Counter
	invalid  metric.Int64Counter
	conns    metric.Int64UpDownCounter
}

// NewReceiver checks opts and fills in defaults; it does not bind until Run.
func NewReceiver(opts ReceiverOptions) (*Receiver, error) {
	if opts.Address == "" && opts.Listener == nil && opts.PacketConn == nil {
		return nil, fmt.Errorf("syslog: receiver address is required")
	}
	if opts.Handler == nil {
		return nil, fmt.Errorf("syslog: receiver handler is required")
	}
	opts.applyDefaults()
	return &Receiver{
		opts:     opts,
		logger:   opts.Logger,
		received: counterOrNoop(opts.Received),
		invalid:  counterOrNoop(opts.Invalid),
		conns:    upDownOrNoop(opts.Connections),
	}, nil
}

// Addr returns the bound address once Run is listening, and nil before.
func (r *Receiver) Addr() net.Addr {
	a, _ := r.addr.Load().(net.Addr)
	return a
}

// Run serves until ctx ends and then returns nil; it returns the error when binding or accepting fails.
func (r *Receiver) Run(ctx context.Context) error {
	if network, _ := listenAddress(r.opts.Address); r.opts.PacketConn != nil ||
		r.opts.Listener == nil && (network == "udp" || network == "unixgram") {
		return r.runPacket(ctx)
	}
	return r.runStream(ctx)
}

func (o *ReceiverOptions) applyDefaults() {
	if o.AppName == "" {
		o.AppName = "syslog"
	}
	if o.Logger == nil {
		o.Logger = slog.Default().With("app", o.AppName)
	}
	if o.MaxMessageSize <= 0 {
		o.MaxMessageSize = DefaultMaxMessageSize
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = DefaultIdleTimeout
	}
}

func counterOrNoop(c metric.Int64Counter) metric.Int64Counter {
	if c == nil {
		return noop.Int64Counter{}
	}
	return c
}

func upDownOrNoop(c metric.Int64UpDownCounter) metric.Int64UpDownCounter {
	if c == nil {
		return noop.Int64UpDownCounter{}
	}
	return c
}

// listenAddress reads a receiver address like a Target, except that a bare host:port means TCP.
func listenAddress(address string) (network, addr string) {
	t := Target(address)
	if !strings.Contains(address, "://") && !strings.HasPrefix(address, "/") {
		t = Target("tcp://" + address)
	}
	return t.Network(), t.Address()
}

func closeOnDone(ctx context.Context, c io.Closer) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

func shuttingDown(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, net.ErrClosed)
}

func (r *Receiver) runStream(ctx context.Context) error {
	listener := r.opts.Listener
	if listener == nil {
		network, addr := listenAddress(r.opts.Address)
		var err error
		if listener, err = (&net.ListenConfig{}).Listen(ctx, network, addr); err != nil {
			return err
		}
	}
	stop := closeOnDone(ctx, listener)
	defer stop()
	defer func() { _ = listener.Close() }()
	r.addr.Store(listener.Addr())
	if r.opts.TLS != nil {
		listener = tls.NewListener(listener, r.opts.TLS)
	}

	r.logger.Info("syslog receiver: listening", "address", listener.Addr().String(), "tls", r.opts.TLS != nil)

	slots := make(chan struct{}, max(r.opts.MaxConns, 0))
	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var delay time.Duration
	for {
		if r.opts.MaxConns > 0 {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return nil
			}
		}
		conn, err := listener.Accept()
		if err != nil {
			if r.opts.MaxConns > 0 {
				<-slots
			}
			if shuttingDown(ctx, err) {
				return nil
			}
			if !slices.ContainsFunc(retryAccept, func(e syscall.Errno) bool { return errors.Is(err, e) }) {
				return err
			}
			delay = min(max(2*delay, 5*time.Millisecond), time.Second)
			r.logger.Warn("syslog receiver: accept failed, retrying", "error", err, "delay", delay)
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		delay = 0
		wg.Go(func() {
			defer func() {
				_ = conn.Close()
				if r.opts.MaxConns > 0 {
					<-slots
				}
			}()
			r.serve(ctx, conn, listener.Addr().Network())
		})
	}
}

func (r *Receiver) serve(ctx context.Context, conn net.Conn, network string) {
	stop := closeOnDone(ctx, conn)
	defer stop()

	if tc, ok := conn.(*tls.Conn); ok {
		_ = conn.SetDeadline(time.Now().Add(r.opts.HandshakeTimeout))
		if err := tc.HandshakeContext(ctx); err != nil {
			r.logger.Warn("syslog receiver: tls handshake failed", "error", err, "peer", conn.RemoteAddr().String())
			return
		}
	}
	r.conns.Add(ctx, 1)
	defer r.conns.Add(context.WithoutCancel(ctx), -1)
	br := bufio.NewReader(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(r.opts.IdleTimeout))
		frame, err := readFrame(br, r.opts.MaxMessageSize)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, os.ErrDeadlineExceeded) || shuttingDown(ctx, err) {
				return
			}
			r.reject(err, nil, network)
			return
		}
		r.dispatch(ctx, frame, network)
	}
}

func (r *Receiver) runPacket(ctx context.Context) error {
	conn := r.opts.PacketConn
	if conn == nil {
		network, addr := listenAddress(r.opts.Address)
		var err error
		if conn, err = (&net.ListenConfig{}).ListenPacket(ctx, network, addr); err != nil {
			return err
		}
	}
	stop := closeOnDone(ctx, conn)
	defer stop()
	defer func() { _ = conn.Close() }()
	r.addr.Store(conn.LocalAddr())

	r.logger.Info("syslog receiver: listening", "address", conn.LocalAddr().String())

	buf := make([]byte, r.opts.MaxMessageSize)
	for {
		n, _, err := conn.ReadFrom(buf)
		if n > 0 {
			frame := make([]byte, n)
			copy(frame, buf[:n])
			r.dispatch(ctx, frame, conn.LocalAddr().Network())
		}
		if err != nil {
			if shuttingDown(ctx, err) {
				return nil
			}
			return err
		}
	}
}

func (r *Receiver) dispatch(ctx context.Context, frame []byte, transport string) {
	msg, err := Parse(frame)
	if err != nil {
		r.reject(err, frame, transport)
		return
	}
	r.received.Add(ctx, 1, metric.WithAttributes(attribute.String(AttrTransport, transport)))
	r.opts.Handler(ctx, msg)
}

func (r *Receiver) reject(err error, frame []byte, transport string) {
	r.invalid.Add(context.Background(), 1, metric.WithAttributes(attribute.String(AttrTransport, transport)))
	if r.opts.OnInvalid != nil {
		r.opts.OnInvalid(err, frame)
		return
	}
	r.logger.Warn("syslog receiver: discarding unparseable frame", "error", err, "bytes", len(frame))
}

func readFrame(br *bufio.Reader, max int) ([]byte, error) {
	first, err := br.Peek(1)
	if err != nil {
		return nil, err
	}
	if first[0] >= '0' && first[0] <= '9' {
		return readCounted(br, max)
	}
	return readLine(br, max)
}

func readCounted(br *bufio.Reader, max int) ([]byte, error) {
	digits := make([]byte, 0, maxLengthDigits)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == ' ' {
			break
		}
		if b < '0' || b > '9' {
			return nil, fmt.Errorf("syslog: invalid octet count")
		}
		if len(digits) == maxLengthDigits {
			return nil, fmt.Errorf("syslog: octet count too long")
		}
		digits = append(digits, b)
	}
	if len(digits) == 0 {
		return nil, fmt.Errorf("syslog: empty octet count")
	}
	length, err := strconv.Atoi(string(digits))
	if err != nil {
		return nil, fmt.Errorf("syslog: invalid octet count %q: %w", digits, err)
	}
	if length > max {
		return nil, fmt.Errorf("syslog: frame of %d bytes exceeds %d", length, max)
	}
	frame := make([]byte, length)
	if _, err := io.ReadFull(br, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > max {
			return nil, fmt.Errorf("syslog: frame exceeds %d bytes", max)
		}
		switch {
		case err == nil:
			return buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF) && len(buf) > 0:
			return buf, nil
		default:
			return nil, err
		}
	}
}
