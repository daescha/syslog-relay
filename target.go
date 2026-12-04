package syslogrelay

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const DefaultPort = 514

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

func (t Target) Network() string {
	network, _ := t.split()
	return network
}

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
