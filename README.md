# syslog-relay

A Go syslog sender, receiver and codec for services that ship audit logs. The sender queues records, survives
target outages and fans out to several targets over TCP, TLS, UDP or unix sockets. The parser keeps structured data
as raw text, so a received message re-marshals byte for byte and a relay forwards it unchanged.

| Part | Does |
|---|---|
| `Relay` | Queues records in memory and sends them as RFC 5424 to every target, with RFC 6587 octet counting on streams |
| `Receiver` | Listens on TCP, TLS, UDP or unix sockets and hands each parsed message to a handler |
| `Parse`, `Message.Marshal` | Parses RFC 5424 with an RFC 3164 fallback and writes RFC 5424 |

## Usage

### Send

```go
relay := syslogrelay.NewRelay(syslogrelay.RelayOptions{
	AppName: "billing",
	TLS:     tlsConfig, // wraps tcp targets; nil sends plain
	OnFull:  syslogrelay.BlockOnFull,
	Meter:   otel.Meter("billing"),
})
defer relay.Shutdown(5 * time.Second)

relay.SetTargets([]syslogrelay.Target{"tcp://siem.example:6514", "udp://10.0.0.5"})
relay.Record(syslogrelay.FacilityAuthPriv, syslogrelay.SeverityInfo, `{"action":"login","user":"alice"}`)
```

- `SetTargets` swaps targets at run time. A kept target keeps its connection and queue.
- A target is `tcp://host:port`, `udp://host:port`, `unix:///path`, `unixgram:///path` or a bare `host[:port]`,
  which means UDP. The port defaults to 514.
- `OnFull` picks what a full queue does: `DropOnFull` drops the record, `BlockOnFull` waits up to `FullTimeout`.
- A failed send pauses the target for `FailureCooldown` and redials. `MaxConnAge` redials healthy connections too,
  with jitter, so records spread across the replicas behind a load balancer.
- `WriteTimeout` bounds each write, so a peer that stops reading fails the send instead of stalling its target.
- `Shutdown` drains the queues until the timeout.

### Receive and forward

```go
recv, err := syslogrelay.NewReceiver(syslogrelay.ReceiverOptions{
	Address:        "tcp://0.0.0.0:6514",
	TLS:            serverTLS,
	MaxMessageSize: 64 << 10,
	Handler: func(ctx context.Context, m syslogrelay.Message) {
		relay.Forward(m) // hostname, app, structured data and message stay as received
	},
	OnInvalid: func(err error, frame []byte) { log.Printf("bad frame %q: %v", frame, err) },
})
if err != nil {
	return err
}
return recv.Run(ctx)
```

- A bare `host:port` receiver address means TCP; use `udp://host:port` for UDP.
- `MaxConns` caps open stream connections; zero means no cap.
- Streams accept newline-terminated and octet-counted frames on the same connection.
- `HandshakeTimeout` (default 10s) bounds the TLS handshake, and `IdleTimeout` (default 5m) closes a stream that
  sends no frame for that long, so silent clients do not hold `MaxConns` slots.
- `Listener` or `PacketConn` replaces binding `Address`, for example to use systemd socket activation.
- `Parse` accepts what real senders emit: it does not enforce RFC 5424 field length limits.
- `Marshal` writes the timestamp with its offset and three or six fractional digits, and `-` when it is zero.

## Metrics

All instruments are OpenTelemetry and optional.

| Instrument | Option | Attributes |
|---|---|---|
| `syslog.forwarded` | `RelayOptions.Meter`, renamed with `ForwardedMetric` | `target` |
| `syslog.dropped` | `RelayOptions.Meter`, renamed with `DroppedMetric` | `error.type`, `target` when known |
| messages received | `ReceiverOptions.Received` | `transport` |
| frames rejected | `ReceiverOptions.Invalid` | `transport` |
| open connections | `ReceiverOptions.Connections` | |

## License

Apache-2.0
