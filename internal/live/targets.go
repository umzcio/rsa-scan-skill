// Package live probes explicitly named network targets (TLS and SSH) and
// reports the key exchanges, protocol versions and certificates they offer.
// It contacts only the targets it is given: no discovery, no port sweeping.
package live

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

// Proto is the protocol a target is probed with.
type Proto string // "tls" | "ssh"

// Target is one host and port to probe.
type Target struct {
	Host  string
	Port  int
	Proto Proto
}

// Addr returns "host:port", with IPv6 literals bracketed ("[::1]:443").
func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// ParseTarget accepts "host", "host:port", "[v6]:port", a bare IP literal,
// "tls://host[:port]" and "ssh://host[:port]". Without a scheme, port 22
// means ssh and anything else tls; with no port, tls uses 443 and ssh 22.
func ParseTarget(s string) (Target, error) {
	in := strings.TrimSpace(s)
	rest := in
	var proto Proto
	if i := strings.Index(rest, "://"); i >= 0 {
		switch scheme := strings.ToLower(rest[:i]); scheme {
		case "tls", "ssh":
			proto = Proto(scheme)
		default:
			return Target{}, fmt.Errorf("target %q: unsupported scheme %q (use tls:// or ssh://)", in, scheme)
		}
		rest = rest[i+3:]
	}
	if rest == "" {
		return Target{}, fmt.Errorf("target %q: empty host", in)
	}

	host, portStr := rest, ""
	if h, p, err := net.SplitHostPort(rest); err == nil {
		if p == "" {
			return Target{}, fmt.Errorf("target %q: empty port", in)
		}
		host, portStr = h, p
	} else if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
		host = rest[1 : len(rest)-1] // "[v6]" without a port
	} else if strings.Contains(rest, ":") && net.ParseIP(rest) == nil {
		return Target{}, fmt.Errorf("target %q: %v", in, err)
	}
	if host == "" || strings.ContainsAny(host, "/ \t[]@?#") {
		return Target{}, fmt.Errorf("target %q: invalid host", in)
	}

	port := 0
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 1 || n > 65535 {
			return Target{}, fmt.Errorf("target %q: invalid port %q", in, portStr)
		}
		port = n
	}
	switch {
	case proto == "" && port == 22:
		proto = "ssh"
	case proto == "":
		proto = "tls"
	}
	if port == 0 {
		port = map[Proto]int{"tls": 443, "ssh": 22}[proto]
	}
	return Target{Host: host, Port: port, Proto: proto}, nil
}

// ParseTargetsFile reads one target per line. Blank lines and '#' comments
// (whole-line or trailing) are ignored; the first bad line is an error.
func ParseTargetsFile(r io.Reader) ([]Target, error) {
	var out []Target
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		t, err := ParseTarget(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, t)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
