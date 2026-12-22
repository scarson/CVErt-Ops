// ABOUTME: Parses SIEM_SYSLOG_ADDR, the endpoint security events are forwarded to.
// ABOUTME: Shared by the syslog writer and the config reload, which refuses a bad address.
package config

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// ParseSyslogAddr splits a SIEM_SYSLOG_ADDR value, "udp://host:port" or
// "tcp://host:port", into the network and address to dial.
func ParseSyslogAddr(addr string) (network, hostPort string, err error) {
	parsed, err := url.Parse(addr)
	if err != nil {
		return "", "", fmt.Errorf("SIEM_SYSLOG_ADDR is not a URL: %w", err)
	}
	network = strings.ToLower(parsed.Scheme)
	if network != "udp" && network != "tcp" {
		return "", "", fmt.Errorf("SIEM_SYSLOG_ADDR scheme must be \"udp\" or \"tcp\", got %q", parsed.Scheme)
	}
	host, port := parsed.Hostname(), parsed.Port()
	if host == "" || port == "" {
		return "", "", fmt.Errorf("SIEM_SYSLOG_ADDR must name a host and a port, got %q", addr)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", "", fmt.Errorf("SIEM_SYSLOG_ADDR port must be between 1 and 65535, got %q", port)
	}
	return network, net.JoinHostPort(host, port), nil
}
