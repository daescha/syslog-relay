package syslogrelay

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// DefaultPort is the port a tcp or udp target uses when it names none.
const DefaultPort = 514

// Target is a syslog destination such as tcp://host:port, unix:///path or a bare host[:port], which means udp.
type Target string

func (t Target) split() (network, address string) {
	if scheme, rest, found := strings.Cut(string(t), "://"); found {
		return strings.ToLower(scheme), rest
	}
	if strings.HasPrefix(string(t), "/") {
		return "unix", string(t)
	}
	return "udp", string(t)
}

// Network returns tcp, udp, unix or unixgram, or the lowercased scheme as written.
func (t Target) Network() string {
	network, _ := t.split()
	return network
}

// Address returns the socket path, or host:port with DefaultPort filled in.
func (t Target) Address() string {
	network, address := t.split()
	if network == "unix" || network == "unixgram" {
		return address
	}
	return net.JoinHostPort(hostPort(address))
}

func hostPort(address string) (host, port string) {
	if host, port, err := net.SplitHostPort(address); err == nil {
		return host, port
	}
	return strings.TrimSuffix(strings.TrimPrefix(address, "["), "]"), strconv.Itoa(DefaultPort)
}

// Validate reports a target with an unknown network, an empty host or path, or a port outside 1..65535.
func (t Target) Validate() error {
	if t == "" {
		return fmt.Errorf("syslog target is empty")
	}
	network, address := t.split()
	switch network {
	case "unix", "unixgram":
		if address == "" {
			return fmt.Errorf("syslog target %q names no socket path", string(t))
		}
		return nil
	case "tcp", "udp":
	default:
		return fmt.Errorf("syslog target %q uses network %q: use tcp, udp, unix or unixgram", string(t), network)
	}
	host, port := hostPort(address)
	if host == "" {
		return fmt.Errorf("syslog target %q names no host", string(t))
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("syslog target %q has port %q, want 1..65535", string(t), port)
	}
	return nil
}
