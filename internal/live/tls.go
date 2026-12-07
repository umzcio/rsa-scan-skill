package live

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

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
	Profile rules.Profile // cnsa2 adds a SecP384r1MLKEM1024 probe
	// Dial replaces the network dialer (tests). Nil uses net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProbeTLS performs up to eight TLS handshakes with t and reports accepted
// legacy versions (TLS 1.0/1.1), whether the hybrid post-quantum key exchange
// is accepted, the classical key exchange negotiated, and the certificate
// chain. A DNS failure, refused connection or timeout ends the probe with one
// skip; a handshake the server rejects is just "not accepted".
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
	// 1. Versions. Go's client only offers TLS 1.0/1.1 when MinVersion says
	// so, and only offers the insecure suites when CipherSuites lists them;
	// no GODEBUG setting is needed.
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		cfg := p.config()
		cfg.MinVersion, cfg.MaxVersion = v, v
		if v <= tls.VersionTLS12 {
			cfg.CipherSuites = legacySuites()
		}
		cs, ok := p.handshake(cfg)
		if ok && v < tls.VersionTLS12 && cs.Version == v {
			name := versionName(v)
			p.add(finding.Finding{
				Algorithm: name, Use: "protocol", Detector: "live.tls.version",
				Evidence: "server accepted " + strings.Replace(name, "TLS", "TLS ", 1),
				Attrs:    map[string]string{"version": name},
			})
		}
	}

	// 2. Hybrid post-quantum key exchange, offered alone. Go also completes
	// the handshake after a HelloRetryRequest, so success means the server
	// accepted this group either way.
	pqOK := p.hybrid(tls.X25519MLKEM768)

	// 3. Classical key exchange.
	cfg := p.config()
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	if cs, ok := p.handshake(cfg); ok {
		if alg, curve, size, known := mapCurve(cs.CurveID); known {
			name := alg
			if curve != "" && curve != alg {
				name += " " + curve
			}
			f := finding.Finding{
				Algorithm: alg, Curve: curve, KeySize: size, Use: "key-exchange", Detector: "live.tls.kex",
				Evidence: fmt.Sprintf("negotiated key exchange %s (%s)", name, versionName(cs.Version)),
				Attrs:    map[string]string{"version": versionName(cs.Version)},
			}
			if !pqOK {
				f.Attrs["pq"] = "none"
			}
			p.add(f)
		}
	}

	// 4. CNSA 2.0 hybrid. The constant is always present on the Go version
	// this module requires (go 1.27), so no not-testable-this-build path.
	if p.o.Profile == rules.CNSA2 {
		p.hybrid(tls.SecP384r1MLKEM1024)
	}
}

// hybrid offers only the given hybrid group over TLS 1.3 and records a
// passing finding if the server accepts it.
func (p *tlsProber) hybrid(id tls.CurveID) bool {
	cfg := p.config()
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{id}
	cs, ok := p.handshake(cfg)
	if !ok || cs.CurveID != id {
		return false
	}
	alg, _, size, _ := mapCurve(id)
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
func (p *tlsProber) handshake(cfg *tls.Config) (tls.ConnectionState, bool) {
	if p.stopped || p.attempts >= maxHandshakes {
		return tls.ConnectionState{}, false
	}
	p.attempts++
	ctx, cancel := context.WithTimeout(p.ctx, p.o.Timeout)
	defer cancel()

	dial := p.o.Dial
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", p.path)
	if err != nil {
		reason := networkFailure(err)
		if reason == "" {
			reason = "unreachable" // any other dial failure: we never reached it
		}
		p.stop(reason, err)
		return tls.ConnectionState{}, false
	}
	tc := tls.Client(conn, cfg)
	defer tc.Close()
	if err := tc.HandshakeContext(ctx); err != nil {
		if reason := networkFailure(err); reason != "" {
			p.stop(reason, err)
		} else if p.firstReject == nil {
			p.firstReject = err
		}
		return tls.ConnectionState{}, false
	}
	cs := tc.ConnectionState()
	if !p.anyOK {
		p.anyOK = true
		p.chain(cs)
	}
	return cs, true
}

func (p *tlsProber) stop(reason finding.SkipReason, err error) {
	p.stopped = true
	p.skips = append(p.skips, finding.Skip{Path: p.path, Reason: reason, Detail: err.Error()})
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
		ev := finding.Redact(ki.Subject)
		if ev == "" {
			ev = "certificate"
		}
		p.add(finding.Finding{
			Algorithm: ki.Algorithm, KeySize: ki.KeySize, Curve: ki.Curve,
			Use: "certificate", Control: ctl, Detector: "live.tls.cert", Evidence: ev,
			Attrs: map[string]string{
				// Kept as parsed (RFC 2253): escaping is the renderer's job.
				"subject":      ki.Subject,
				"issuer":       ki.Issuer,
				"notAfter":     ki.NotAfter.UTC().Format(time.RFC3339),
				"isCA":         fmt.Sprint(ki.IsCA),
				"sigAlgorithm": ki.SigAlgorithm,
				"fingerprint":  ki.Fingerprint,
				"sans":         strings.Join(ki.SANs, ","),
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
