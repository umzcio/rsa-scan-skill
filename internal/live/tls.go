package live

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"rsascan/internal/finding"
	"rsascan/internal/keyparse"
	"rsascan/internal/rules"
)

// DefaultTimeout bounds each handshake when ProbeOptions.Timeout is zero.
const DefaultTimeout = 5 * time.Second

// maxHandshakes caps the connections made to one target.
const maxHandshakes = 8

// notDetectableDetail is recorded for every target: what v1 does not test.
const notDetectableDetail = "finite-field DHE, SSLv3 and cipher-suite enumeration are not tested in v1"

// ProbeOptions configures a live probe.
type ProbeOptions struct {
	Timeout time.Duration // per handshake; DefaultTimeout if zero
	Profile rules.Profile // kept for callers; every profile runs the same probes
	// ClientVersion is sent in the SSH identification string; "dev" if empty.
	ClientVersion string
	// Dial replaces the network dialer (tests). Nil uses net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProbeTLS performs up to eight TLS handshakes with t and reports accepted
// legacy versions (TLS 1.0/1.1), whether the hybrid post-quantum key exchange
// is accepted, the classical key exchange negotiated, and the certificate
// chain. A DNS failure, refused connection or timeout before any handshake
// has succeeded ends the probe with one skip; after a success, and for any
// handshake the server rejects, the configuration is just "not accepted".
func ProbeTLS(ctx context.Context, t Target, o ProbeOptions) ([]finding.Finding, []finding.Skip) {
	p := &tlsProber{ctx: ctx, t: t, o: o, path: t.Addr()}
	if p.o.Timeout <= 0 {
		p.o.Timeout = DefaultTimeout
	}
	p.run()
	if !p.stopped && !p.anyOK {
		detail := "no TLS handshake accepted"
		if p.firstReject != nil {
			detail += ": " + p.firstReject.Error()
		}
		p.skips = append(p.skips, finding.Skip{Path: p.path, Reason: "refused", Detail: detail})
	}
	p.skips = append(p.skips, finding.Skip{Path: p.path, Reason: "not-detectable-v1", Detail: notDetectableDetail})
	return p.findings, p.skips
}

type tlsProber struct {
	ctx  context.Context
	t    Target
	o    ProbeOptions
	path string

	findings    []finding.Finding
	skips       []finding.Skip
	attempts    int
	stopped     bool  // a network failure ended the probe
	anyOK       bool  // some handshake succeeded (the chain was recorded)
	firstReject error // first handshake the server rejected
}

// legacySuites is every TLS 1.0–1.2 suite Go implements, including the
// insecure ones Go leaves out by default (RSA key exchange, 3DES, RC4, CBC
// SHA-256), so a legacy-only server can still complete a handshake.
func legacySuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

func (p *tlsProber) run() {
	// Modern first: a target that silently drops legacy hellos must not cost
	// us the TLS 1.2/1.3 results (R23).

	// 1. TLS 1.3 and 1.2. The 1.2 probe offers every suite Go implements, so
	// a server that only does RSA key transport still completes it.
	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		p.version(v)
	}

	// 2. Hybrid post-quantum key exchange, each group offered alone. Go also
	// completes the handshake after a HelloRetryRequest, so success means the
	// server accepted this group either way. The CNSA 2.0 hybrid is probed
	// under every profile (R37): the profile only decides, at render time,
	// whether a finding passes, so one CBOM renders correctly under both. Its
	// constant is always present on the Go version this module requires
	// (go 1.27), so there is no not-testable-this-build path.
	pqOK := p.hybrid(tls.X25519MLKEM768)
	pqOK = p.hybrid(tls.SecP384r1MLKEM1024) || pqOK

	// 3. Classical key exchange: ECDHE groups, plus every suite so that RSA
	// key transport is negotiated (and reported) if it is all the server has.
	cfg := p.config()
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	cfg.CipherSuites = legacySuites()
	cfg.MinVersion = tls.VersionTLS10 // legacy-only servers still get a kex finding
	if cs, ok := p.handshake(cfg, "classical key-exchange"); ok {
		p.classical(cs, pqOK)
	}

	// 4. Legacy versions, last. Go's client only offers TLS 1.0/1.1 when
	// MinVersion says so, and only offers the insecure suites when
	// CipherSuites lists them; no GODEBUG setting is needed.
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if cs, ok := p.version(v); ok && cs.Version == v {
			name := versionName(v)
			p.add(finding.Finding{
				Algorithm: name, Use: "protocol", Detector: "live.tls.version",
				Evidence: "server accepted " + strings.Replace(name, "TLS", "TLS ", 1),
				Attrs:    map[string]string{"version": name},
			})
		}
	}
}

// version makes one handshake pinned to TLS version v.
func (p *tlsProber) version(v uint16) (tls.ConnectionState, bool) {
	cfg := p.config()
	cfg.MinVersion, cfg.MaxVersion = v, v
	if v <= tls.VersionTLS12 {
		cfg.CipherSuites = legacySuites()
	}
	return p.handshake(cfg, versionName(v))
}

// classical records the key exchange the classical probe negotiated: an
// ECDHE group, or RSA key transport (R22), the worst harvest-now-decrypt-later
// case because recording the traffic and later breaking one RSA key recovers
// every session.
func (p *tlsProber) classical(cs tls.ConnectionState, pqOK bool) {
	ver := versionName(cs.Version)
	f := finding.Finding{Use: "key-exchange", Detector: "live.tls.kex", Attrs: map[string]string{"version": ver}}
	if alg, curve, size, known := mapCurve(cs.CurveID); known {
		name := alg
		if curve != "" && curve != alg {
			name += " " + curve
		}
		f.Algorithm, f.Curve, f.KeySize = alg, curve, size
		f.Evidence = fmt.Sprintf("negotiated key exchange %s (%s)", name, ver)
	} else if suite := tls.CipherSuiteName(cs.CipherSuite); strings.HasPrefix(suite, "TLS_RSA_WITH_") {
		f.Algorithm = "RSA"
		if len(cs.PeerCertificates) > 0 && cs.PeerCertificates[0] != nil {
			if pub, ok := cs.PeerCertificates[0].PublicKey.(*rsa.PublicKey); ok {
				f.KeySize = pub.N.BitLen()
			}
		}
		f.Evidence = fmt.Sprintf("negotiated RSA key transport %s (%s)", suite, ver)
	} else {
		return
	}
	if !pqOK {
		f.Attrs["pq"] = "none"
	}
	p.add(f)
}

// hybrid offers only the given hybrid group over TLS 1.3 and records a
// passing finding if the server accepts it.
func (p *tlsProber) hybrid(id tls.CurveID) bool {
	cfg := p.config()
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{id}
	alg, _, size, _ := mapCurve(id)
	cs, ok := p.handshake(cfg, alg)
	if !ok || cs.CurveID != id {
		return false
	}
	p.add(finding.Finding{
		Algorithm: alg, KeySize: size, Use: "key-exchange", Detector: "live.tls.pq",
		Evidence: "TLS 1.3 key exchange " + alg + " accepted",
		Attrs:    map[string]string{"version": versionName(cs.Version)},
	})
	return true
}

func (p *tlsProber) config() *tls.Config {
	cfg := &tls.Config{
		// We observe what the server offers; nothing is trusted or sent over
		// these connections, and unverifiable chains must still be reported.
		InsecureSkipVerify: true, //nolint:gosec // G402: observation only, see above
	}
	if net.ParseIP(p.t.Host) == nil {
		cfg.ServerName = p.t.Host
	}
	return cfg
}

// handshake makes one connection with its own deadline. ok is false if the
// probe has stopped, the cap is reached, or the server rejected cfg.
// probe names the attempt in any skip it causes.
func (p *tlsProber) handshake(cfg *tls.Config, probe string) (tls.ConnectionState, bool) {
	if p.stopped || p.attempts >= maxHandshakes {
		return tls.ConnectionState{}, false
	}
	if err := p.ctx.Err(); err != nil { // the caller's deadline: always stop
		p.stop("timeout", err)
		return tls.ConnectionState{}, false
	}
	p.attempts++
	ctx, cancel := context.WithTimeout(p.ctx, p.o.Timeout)
	defer cancel()

	conn, reason, err := dialTarget(ctx, p.o, p.path)
	if err != nil {
		p.fail(probe, reason, err)
		return tls.ConnectionState{}, false
	}
	tc := tls.Client(conn, cfg)
	defer tc.Close()
	if err := tc.HandshakeContext(ctx); err != nil {
		p.fail(probe, networkFailure(err), err)
		return tls.ConnectionState{}, false
	}
	cs := tc.ConnectionState()
	if !p.anyOK {
		p.anyOK = true
		p.chain(cs)
	}
	return cs, true
}

// fail handles a failed handshake. A network failure (reason != "") before
// any handshake has succeeded means the target cannot be probed: record it
// and stop. After a success a network failure does not stop the probe (R23),
// but its result is unknown, so it is recorded as a skip naming the probe
// (R24). A TLS-level rejection means the server did not accept this
// configuration.
func (p *tlsProber) fail(probe string, reason finding.SkipReason, err error) {
	switch {
	case reason != "" && !p.anyOK:
		p.stop(reason, err)
	case reason != "":
		what := map[finding.SkipReason]string{
			"timeout": "timed out", "refused": "was refused", "unreachable": "could not connect",
		}[reason]
		p.skips = append(p.skips, finding.Skip{Path: p.path, Reason: reason,
			Detail: probe + " probe " + what + " after success; result unknown"})
	case p.firstReject == nil:
		p.firstReject = err
	}
}

func (p *tlsProber) stop(reason finding.SkipReason, err error) {
	p.stopped = true
	p.skips = append(p.skips, finding.Skip{Path: p.path, Reason: reason, Detail: err.Error()})
}

// dialTarget connects to addr with o.Dial (or a net.Dialer). On error the
// reason classifies the failure; any dial failure that is not a recognized
// network failure counts as "unreachable".
func dialTarget(ctx context.Context, o ProbeOptions, addr string) (net.Conn, finding.SkipReason, error) {
	dial := o.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		reason := networkFailure(err)
		if reason == "" {
			reason = "unreachable"
		}
		return nil, reason, err
	}
	return conn, "", nil
}

// networkFailure classifies errors that mean the target cannot be probed at
// all. It returns "" for anything else (e.g. a TLS alert: not accepted).
func networkFailure(err error) finding.SkipReason {
	var dnsErr *net.DNSError
	var errno syscall.Errno
	var netErr net.Error
	switch {
	case errors.As(err, &dnsErr):
		return "unreachable"
	case errors.As(err, &errno) && (errno == syscall.ECONNREFUSED || errno == wsaECONNREFUSED):
		return "refused"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled),
		errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	}
	return ""
}

// wsaECONNREFUSED is Windows' WSAECONNREFUSED, which syscall.ECONNREFUSED
// does not match there. On other systems no error carries this number.
const wsaECONNREFUSED syscall.Errno = 10061

// chain records each certificate the server sent: the leaf is the operator's
// to fix, intermediates and roots belong to the CA.
func (p *tlsProber) chain(cs tls.ConnectionState) {
	for i, c := range cs.PeerCertificates {
		if c == nil {
			continue
		}
		ki := keyparse.FromCert(c)
		ctl := finding.Control("ca")
		if i == 0 {
			ctl = "you"
		}
		subject, issuer := certText(ki.Subject), certText(ki.Issuer)
		sans := make([]string, len(ki.SANs))
		for i, n := range ki.SANs {
			sans[i] = finding.EscapeControls(n)
		}
		ev := finding.Redact(subject)
		if ev == "" {
			ev = "certificate"
		}
		p.add(finding.Finding{
			Algorithm: ki.Algorithm, KeySize: ki.KeySize, Curve: ki.Curve,
			Use: "certificate", Control: ctl, Detector: "live.tls.cert", Evidence: ev,
			Attrs: map[string]string{
				// Kept as parsed (RFC 2253): escaping is the renderer's job.
				"subject":      subject,
				"issuer":       issuer,
				"notAfter":     ki.NotAfter.UTC().Format(time.RFC3339),
				"isCA":         fmt.Sprint(ki.IsCA),
				"sigAlgorithm": ki.SigAlgorithm,
				"fingerprint":  ki.Fingerprint,
				"sans":         certText(strings.Join(sans, ",")),
			},
		})
	}
}

// add fills the fields every live TLS finding shares.
func (p *tlsProber) add(f finding.Finding) {
	f.Surface, f.Path = "live", p.path
	if f.Control == "" {
		f.Control = "you"
	}
	p.findings = append(p.findings, f)
}

// mapCurve maps a negotiated TLS group to canonical finding fields.
func mapCurve(id tls.CurveID) (alg, curve string, size int, ok bool) {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", "", 0, true
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", "", 0, true
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", "", 0, true
	case tls.MLKEM1024:
		return "ML-KEM", "", 1024, true
	case tls.X25519:
		return "X25519", "X25519", 0, true
	case tls.CurveP256:
		return "ECDH", "P-256", 0, true
	case tls.CurveP384:
		return "ECDH", "P-384", 0, true
	case tls.CurveP521:
		return "ECDH", "P-521", 0, true
	}
	return "", "", 0, false
}

// versionName gives the canonical "TLS1.x" spelling.
func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// maxCertText bounds each certificate attribute: the server picks this text.
const maxCertText = 1024

// certText makes server-chosen certificate text safe to store: control and
// invisible characters escaped, and at most maxCertText bytes, cut on a rune
// boundary.
func certText(s string) string {
	s = finding.EscapeControls(s)
	if len(s) <= maxCertText {
		return s
	}
	cut := maxCertText
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
