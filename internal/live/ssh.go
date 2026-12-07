package live

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"

	"rsascan/internal/finding"
)

// defaultClientVersion is sent in our SSH identification line when
// ProbeOptions.ClientVersion is empty.
const defaultClientVersion = "dev"

const (
	sshMaxLine       = 255   // RFC 4253 section 4.2: identification line limit
	sshMaxPreLines   = 20    // lines tolerated before the "SSH-" banner
	sshMaxPacket     = 35000 // RFC 4253 section 6.1: minimum a server must accept
	sshMsgKexInit    = 20
	sshCookieLen     = 16
	sshMinPacketBody = 1 + 1 + sshCookieLen // padding_length, msg type, cookie
)

// ProbeSSH connects to t, exchanges identification strings and reads the
// server's KEXINIT, then closes the connection. The whole probe is bounded
// by o.Timeout. It records the key exchange (post-quantum hybrid or the first
// classical one) and one finding per host-key family.
func ProbeSSH(ctx context.Context, t Target, o ProbeOptions) ([]finding.Finding, []finding.Skip) {
	path := t.Addr()
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	skip := func(reason finding.SkipReason, detail string) ([]finding.Finding, []finding.Skip) {
		return nil, []finding.Skip{{Path: path, Reason: reason, Detail: detail}}
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	conn, reason, err := dialTarget(ctx, o, path)
	if err != nil {
		return skip(reason, err.Error())
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	fail := func(err error) ([]finding.Finding, []finding.Skip) {
		var me malformedError
		switch {
		case errors.As(err, &me), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return skip("malformed", err.Error())
		}
		if r := networkFailure(err); r != "" {
			return skip(r, err.Error())
		}
		if ctx.Err() != nil {
			return skip("timeout", err.Error())
		}
		return skip("unreachable", err.Error())
	}

	br := bufio.NewReaderSize(conn, 1024)
	banner, err := readBanner(br)
	if err != nil {
		return fail(err)
	}
	if _, err := io.WriteString(conn, "SSH-2.0-rsa_scan_"+sanitizeVersion(o.ClientVersion)+"\r\n"); err != nil {
		return fail(err)
	}
	kex, hostKeys, err := readKexInit(br)
	if err != nil {
		return fail(err)
	}
	return sshFindings(path, banner, kex, hostKeys)
}

type malformedError string

func (e malformedError) Error() string { return "malformed SSH: " + string(e) }

// sanitizeVersion keeps the version legal inside an SSH identification string
// (RFC 4253 section 4.2: printable ASCII, no spaces or dashes).
func sanitizeVersion(v string) string {
	var b strings.Builder
	for _, r := range v {
		if r > ' ' && r < 0x7f && r != '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return defaultClientVersion
	}
	return b.String()
}

// readBanner returns the server identification line, skipping at most
// sshMaxPreLines lines that do not start with "SSH-".
func readBanner(br *bufio.Reader) (string, error) {
	for pre := 0; pre <= sshMaxPreLines; pre++ {
		var line []byte
		for {
			c, err := br.ReadByte()
			if err != nil {
				return "", err
			}
			if c == '\n' {
				break
			}
			if len(line) >= sshMaxLine {
				return "", malformedError("identification line over 255 bytes")
			}
			line = append(line, c)
		}
		s := strings.TrimSuffix(string(line), "\r")
		if strings.HasPrefix(s, "SSH-") {
			if !strings.HasPrefix(s, "SSH-2.0-") && !strings.HasPrefix(s, "SSH-1.99-") {
				return "", malformedError("unsupported protocol version in banner")
			}
			return s, nil
		}
	}
	return "", malformedError("too many lines before the SSH banner")
}

// readKexInit reads one binary packet and parses the kex_algorithms and
// server_host_key_algorithms name-lists from a KEXINIT.
func readKexInit(r io.Reader) (kex, hostKeys []string, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < sshMinPacketBody || n > sshMaxPacket { // checked before allocating
		return nil, nil, malformedError("packet length out of range")
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, nil, err
	}
	pad := int(pkt[0])
	if pad+1 > len(pkt) {
		return nil, nil, malformedError("bad padding length")
	}
	payload := pkt[1 : len(pkt)-pad]
	if len(payload) < 1+sshCookieLen || payload[0] != sshMsgKexInit {
		return nil, nil, malformedError("first packet is not KEXINIT")
	}
	rest := payload[1+sshCookieLen:]
	for i := 0; i < 2; i++ {
		if len(rest) < 4 {
			return nil, nil, malformedError("truncated name-list")
		}
		l := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(l) > uint64(len(rest)) {
			return nil, nil, malformedError("name-list overruns packet")
		}
		var names []string
		if l > 0 {
			names = strings.Split(string(rest[:l]), ",")
		}
		if i == 0 {
			kex = names
		} else {
			hostKeys = names
		}
		rest = rest[l:]
	}
	return kex, hostKeys, nil
}

// printable keeps printable ASCII only: server-controlled text must not carry
// control characters (terminal escapes) into reports.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
}

const maxOfferedBytes = 1024

func capOffered(s string) string {
	if len(s) > maxOfferedBytes {
		return s[:maxOfferedBytes] + "…"
	}
	return s
}

// unrecognised names the entries of list for a not-detectable-v1 skip.
func unrecognised(what string, list []string) string {
	return capOffered(what + " not recognised: " + printable(strings.Join(list, ",")))
}

func sshFindings(path, banner string, kex, hostKeys []string) ([]finding.Finding, []finding.Skip) {
	var out []finding.Finding
	var skips []finding.Skip
	common := func(f finding.Finding, offered []string) finding.Finding {
		f.Surface, f.Path, f.Control = "live", path, "you"
		f.Attrs = map[string]string{
			"banner":  finding.Redact(printable(banner)),
			"offered": capOffered(printable(strings.Join(offered, ","))),
		}
		return f
	}

	// Key exchange: post-quantum hybrids pass; otherwise report the first
	// classical algorithm with pq=none.
	seen := map[string]bool{}
	for _, k := range kex {
		alg := ""
		switch k {
		case "mlkem768x25519-sha256":
			alg = "X25519MLKEM768"
		case "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com":
			alg = "SNTRUP761X25519"
		}
		if alg == "" || seen[alg] {
			continue
		}
		seen[alg] = true
		out = append(out, common(finding.Finding{
			Algorithm: alg, Use: "key-exchange", Detector: "live.ssh.kex",
			Evidence: finding.Redact("kex: " + printable(k)),
		}, kex))
	}
	if len(seen) == 0 {
		for _, k := range kex {
			if alg, curve, size, ok := sshClassicalKex(k); ok {
				f := common(finding.Finding{
					Algorithm: alg, Curve: curve, KeySize: size, Use: "key-exchange", Detector: "live.ssh.kex",
					Evidence: finding.Redact("kex: " + printable(k)),
				}, kex)
				f.Attrs["pq"] = "none"
				out = append(out, f)
				break
			}
		}
	}

	if len(out) == 0 {
		skips = append(skips, finding.Skip{Path: path, Reason: "not-detectable-v1", Detail: unrecognised("key exchange", kex)})
	}
	nKex := len(out)

	// Host keys: one finding per algorithm family and curve.
	done := map[string]bool{}
	for _, h := range hostKeys {
		alg, curve := sshHostKey(h)
		if alg == "" || done[alg+"/"+curve] {
			continue
		}
		done[alg+"/"+curve] = true
		out = append(out, common(finding.Finding{
			Algorithm: alg, Curve: curve, Use: "signature", Detector: "live.ssh.hostkey",
			Evidence: finding.Redact("host key: " + printable(h)),
		}, hostKeys))
	}
	if len(out) == nKex {
		skips = append(skips, finding.Skip{Path: path, Reason: "not-detectable-v1", Detail: unrecognised("host key algorithms", hostKeys)})
	}
	return out, skips
}

func sshClassicalKex(k string) (alg, curve string, size int, ok bool) {
	switch {
	case strings.HasPrefix(k, "curve25519"):
		return "X25519", "X25519", 0, true
	case strings.HasPrefix(k, "ecdh-sha2-nistp"):
		c := map[string]string{"256": "P-256", "384": "P-384", "521": "P-521"}[strings.TrimPrefix(k, "ecdh-sha2-nistp")]
		return "ECDH", c, 0, c != ""
	case strings.HasPrefix(k, "diffie-hellman-"):
		sizes := map[string]int{
			"diffie-hellman-group1-sha1": 1024, "diffie-hellman-group14-sha1": 2048,
			"diffie-hellman-group14-sha256": 2048, "diffie-hellman-group16-sha512": 4096,
			"diffie-hellman-group18-sha512": 8192,
		}
		return "DH", "", sizes[k], true
	}
	return "", "", 0, false
}

// sshHostKey maps a host-key algorithm name (certificate variants included)
// to a canonical algorithm and curve; unknown names give "".
func sshHostKey(h string) (alg, curve string) {
	h = strings.TrimSuffix(h, "-cert-v01@openssh.com")
	switch {
	case h == "ssh-rsa", strings.HasPrefix(h, "rsa-sha2-"):
		return "RSA", ""
	case h == "ssh-dss":
		return "DSA", ""
	case h == "ssh-ed25519":
		return "EdDSA", "Ed25519"
	case strings.HasPrefix(h, "ecdsa-sha2-nistp"):
		if c := map[string]string{"256": "P-256", "384": "P-384", "521": "P-521"}[strings.TrimPrefix(h, "ecdsa-sha2-nistp")]; c != "" {
			return "ECDSA", c
		}
	}
	return "", ""
}
