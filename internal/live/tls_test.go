package live

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"rsascan/internal/finding"
	"rsascan/internal/keyparse"
	"rsascan/internal/rules"
)

// testCert returns a certificate signed by an intermediate CA, plus the
// parsed leaf. The chain served is [leaf, intermediate].
func testCert(t *testing.T, cn string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost", "test.example"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey, Leaf: leaf}, leaf
}

// tlsServer serves TLS handshakes on 127.0.0.1:0 until the test ends and
// returns the target pointing at it.
func tlsServer(t *testing.T, cfg *tls.Config) Target {
	t.Helper()
	if len(cfg.Certificates) == 0 && cfg.GetCertificate == nil {
		c, _ := testCert(t, "localhost")
		cfg.Certificates = []tls.Certificate{c}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Proto: "tls"}
}

func byAlg(fs []finding.Finding, alg string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Algorithm == alg {
			out = append(out, f)
		}
	}
	return out
}

func byDetector(fs []finding.Finding, det string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Detector == det {
			out = append(out, f)
		}
	}
	return out
}

const wantNotDetectableDetail = "finite-field DHE, SSLv3 and cipher-suite enumeration are not tested in v1"

// checkSkips asserts the skips are exactly the given reasons (in order)
// followed by the always-present not-detectable-v1 skip, all at path.
func checkSkips(t *testing.T, skips []finding.Skip, path string, reasons ...finding.SkipReason) {
	t.Helper()
	want := append(reasons, "not-detectable-v1")
	if len(skips) != len(want) {
		t.Fatalf("skips = %+v, want reasons %v", skips, want)
	}
	for i, r := range want {
		if skips[i].Reason != r || skips[i].Path != path || !finding.ValidSkipReason(skips[i].Reason) {
			t.Errorf("skip[%d] = %+v, want reason %q path %q", i, skips[i], r, path)
		}
	}
	if last := skips[len(skips)-1]; last.Detail != wantNotDetectableDetail {
		t.Errorf("not-detectable-v1 detail = %q", last.Detail)
	}
}

func opts(p rules.Profile) ProbeOptions {
	return ProbeOptions{Timeout: 2 * time.Second, Profile: p}
}

// The test servers name their groups: which classical curve a default Go
// server picks has changed between Go releases.
var (
	pqGroups        = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519}
	classicalGroups = []tls.CurveID{tls.X25519}
)

func TestProbeTLSPQServer(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{CurvePreferences: pqGroups})
	path := tgt.Addr()
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, path)

	for _, f := range fs {
		if f.Surface != "live" || f.Path != path || f.Evidence == "" {
			t.Errorf("bad finding %+v", f)
		}
	}
	pq := byAlg(fs, "X25519MLKEM768")
	if len(pq) != 1 || pq[0].Use != "key-exchange" || pq[0].Detector != "live.tls.pq" || pq[0].Control != "you" {
		t.Fatalf("PQ findings = %+v", pq)
	}
	r, _ := rules.Load()
	if c := r.Classify(pq[0], rules.General); !c.Passes {
		t.Errorf("X25519MLKEM768 should pass general: %+v", c)
	}
	if v := byDetector(fs, "live.tls.version"); len(v) != 0 {
		t.Errorf("default server should not accept TLS 1.0/1.1: %+v", v)
	}
	// R37: the CNSA 2.0 hybrid is probed under every profile; the profile
	// only decides at render time whether it passes.
	if h := byAlg(fs, "SecP384r1MLKEM1024"); len(h) != 1 || h[0].Detector != "live.tls.pq" {
		t.Errorf("SecP384r1MLKEM1024 not probed under general: %+v", h)
	} else if c := r.Classify(h[0], rules.General); !c.Passes {
		t.Errorf("SecP384r1MLKEM1024 should pass general: %+v", c)
	}
	kex := byDetector(fs, "live.tls.kex")
	if len(kex) != 1 || kex[0].Algorithm != "X25519" || kex[0].Curve != "X25519" || kex[0].Attrs["pq"] != "" {
		t.Errorf("classical kex = %+v", kex)
	}

	certs := byDetector(fs, "live.tls.cert")
	if len(certs) != 2 {
		t.Fatalf("cert findings = %+v", certs)
	}
	leaf, ca := certs[0], certs[1]
	if leaf.Control != "you" || leaf.Use != "certificate" || leaf.Algorithm != "ECDSA" || leaf.Curve != "P-256" {
		t.Errorf("leaf = %+v", leaf)
	}
	if leaf.Attrs["isCA"] != "false" || !strings.Contains(leaf.Attrs["subject"], "localhost") ||
		!strings.Contains(leaf.Attrs["issuer"], "Test Intermediate CA") || leaf.Attrs["sigAlgorithm"] != "ECDSA-SHA384" ||
		leaf.Attrs["sans"] != "localhost,test.example,127.0.0.1" || !strings.HasPrefix(leaf.Attrs["fingerprint"], "SHA256:") {
		t.Errorf("leaf attrs = %+v", leaf.Attrs)
	}
	if _, err := time.Parse(time.RFC3339, leaf.Attrs["notAfter"]); err != nil {
		t.Errorf("notAfter %q: %v", leaf.Attrs["notAfter"], err)
	}
	if ca.Control != "ca" || ca.Curve != "P-384" || ca.Attrs["isCA"] != "true" {
		t.Errorf("intermediate = %+v", ca)
	}
}

func TestProbeTLSClassicalOnly(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, tgt.Addr())
	if pq := byDetector(fs, "live.tls.pq"); len(pq) != 0 {
		t.Errorf("unexpected PQ findings %+v", pq)
	}
	kex := byDetector(fs, "live.tls.kex")
	if len(kex) != 1 || kex[0].Algorithm != "X25519" || kex[0].Curve != "X25519" ||
		kex[0].Use != "key-exchange" || kex[0].Attrs["pq"] != "none" {
		t.Fatalf("kex = %+v", kex)
	}
}

func TestProbeTLSClassicalCurveMapping(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}})
	fs, _ := ProbeTLS(context.Background(), tgt, opts(rules.General))
	kex := byDetector(fs, "live.tls.kex")
	if len(kex) != 1 || kex[0].Algorithm != "ECDH" || kex[0].Curve != "P-384" || kex[0].Attrs["pq"] != "none" {
		t.Fatalf("kex = %+v", kex)
	}
}

func TestProbeTLSCNSA2Hybrid(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{})
	fs, _ := ProbeTLS(context.Background(), tgt, opts(rules.CNSA2))
	h := byAlg(fs, "SecP384r1MLKEM1024")
	if len(h) != 1 || h[0].Detector != "live.tls.pq" || h[0].Use != "key-exchange" {
		t.Fatalf("SecP384r1MLKEM1024 = %+v", h)
	}
	r, _ := rules.Load()
	if c := r.Classify(h[0], rules.CNSA2); !c.Passes {
		t.Errorf("SecP384r1MLKEM1024 should pass cnsa2: %+v", c)
	}

	// Only the CNSA 2.0 hybrid: found under general too, and the classical
	// key exchange is not marked as lacking post-quantum protection.
	tgt = tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}})
	fs, _ = ProbeTLS(context.Background(), tgt, opts(rules.General))
	if h := byAlg(fs, "SecP384r1MLKEM1024"); len(h) != 1 {
		t.Errorf("general: SecP384r1MLKEM1024 = %+v", h)
	}
	if kex := byDetector(fs, "live.tls.kex"); len(kex) != 1 || kex[0].Attrs["pq"] != "" {
		t.Errorf("general: kex = %+v", kex)
	}

	// A server without the CNSA 2.0 hybrid gives no such finding.
	tgt = tlsServer(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}})
	fs, _ = ProbeTLS(context.Background(), tgt, opts(rules.CNSA2))
	if h := byAlg(fs, "SecP384r1MLKEM1024"); len(h) != 0 {
		t.Errorf("unexpected %+v", h)
	}
	if len(byAlg(fs, "X25519MLKEM768")) != 1 {
		t.Errorf("X25519MLKEM768 missing: %+v", fs)
	}
}

func TestMapCurve(t *testing.T) {
	tests := []struct {
		id         tls.CurveID
		alg, curve string
		size       int
	}{
		{tls.X25519MLKEM768, "X25519MLKEM768", "", 0},
		{tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", "", 0},
		{tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", "", 0},
		{tls.MLKEM1024, "ML-KEM", "", 1024},
		{tls.X25519, "X25519", "X25519", 0},
		{tls.CurveP256, "ECDH", "P-256", 0},
		{tls.CurveP384, "ECDH", "P-384", 0},
		{tls.CurveP521, "ECDH", "P-521", 0},
	}
	for _, tc := range tests {
		alg, curve, size, ok := mapCurve(tc.id)
		if !ok || alg != tc.alg || curve != tc.curve || size != tc.size {
			t.Errorf("mapCurve(%v) = %q %q %d %v", tc.id, alg, curve, size, ok)
		}
	}
	if _, _, _, ok := mapCurve(0); ok {
		t.Error("mapCurve(0) ok")
	}
}

func TestProbeTLSLegacyVersion(t *testing.T) {
	suites := []uint16{}
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		suites = append(suites, s.ID)
	}
	tgt := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: suites})
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, tgt.Addr())
	v := byDetector(fs, "live.tls.version")
	if len(v) != 2 || v[0].Algorithm != "TLS1.0" || v[1].Algorithm != "TLS1.1" {
		t.Fatalf("version findings = %+v", v)
	}
	for _, f := range v {
		if f.Use != "protocol" || f.Control != "you" || f.Path != tgt.Addr() {
			t.Errorf("%+v", f)
		}
	}
	// Each certificate is reported once, from the first successful handshake.
	if c := byDetector(fs, "live.tls.cert"); len(c) != 2 {
		t.Errorf("cert findings = %d", len(c))
	}
}

func TestProbeTLSRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	tgt := Target{Host: "127.0.0.1", Port: port, Proto: "tls"}
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	if len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
	checkSkips(t, skips, tgt.Addr(), "refused")
}

func TestProbeTLSStall(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	accepts := 0
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns, accepts = append(conns, c), accepts+1
			mu.Unlock()
		}
	}()
	tgt := Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Proto: "tls"}
	start := time.Now()
	fs, skips := ProbeTLS(context.Background(), tgt, ProbeOptions{Timeout: 300 * time.Millisecond, Profile: rules.General})
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("took %v", el)
	}
	if len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
	checkSkips(t, skips, tgt.Addr(), "timeout")
	mu.Lock()
	defer mu.Unlock()
	if accepts != 1 {
		t.Errorf("handshakes attempted after timeout: %d connections", accepts)
	}
}

func TestProbeTLSDialFailures(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want finding.SkipReason
	}{
		{"dns", &net.DNSError{Err: "no such host", Name: "nope.invalid", IsNotFound: true}, "unreachable"},
		{"no route", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no route to host")}, "unreachable"},
		{"deadline", context.DeadlineExceeded, "timeout"},
	}
	for _, tc := range tests {
		calls := 0
		o := opts(rules.General)
		o.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			calls++
			if addr != "nope.invalid:443" {
				t.Errorf("%s: dialed %q", tc.name, addr)
			}
			return nil, tc.err
		}
		tgt := Target{Host: "nope.invalid", Port: 443, Proto: "tls"}
		fs, skips := ProbeTLS(context.Background(), tgt, o)
		if len(fs) != 0 || calls != 1 {
			t.Errorf("%s: findings %+v, %d dials", tc.name, fs, calls)
		}
		checkSkips(t, skips, "nope.invalid:443", tc.want)
	}
}

func TestProbeTLSNotTLS(t *testing.T) {
	// A server that answers with plain text: every handshake is rejected,
	// which is recorded rather than reported as a clean target.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
			c.Close()
		}
	}()
	tgt := Target{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Proto: "tls"}
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	if len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
	checkSkips(t, skips, tgt.Addr(), "refused")
	if !strings.Contains(skips[0].Detail, "no TLS handshake") {
		t.Errorf("detail = %q", skips[0].Detail)
	}
}

func TestProbeTLSServerName(t *testing.T) {
	var mu sync.Mutex
	var names []string
	cert, _ := testCert(t, "localhost")
	cfg := &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		names = append(names, h.ServerName)
		mu.Unlock()
		return &cert, nil
	}}
	srv := tlsServer(t, cfg)
	addr := srv.Addr()
	o := opts(rules.General)
	o.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	if fs, _ := ProbeTLS(context.Background(), Target{Host: "test.example", Port: 443, Proto: "tls"}, o); len(fs) == 0 {
		t.Fatal("no findings through Dial hook")
	}
	ProbeTLS(context.Background(), srv, o) // IP literal: no SNI
	mu.Lock()
	defer mu.Unlock()
	if len(names) == 0 || names[0] != "test.example" || names[len(names)-1] != "" {
		t.Errorf("SNI seen = %q", names)
	}
}

func TestProbeHostileSubjectStored(t *testing.T) {
	const cn = "</script><img src=x onerror=alert(1)>"
	cert, leaf := testCert(t, cn)
	tgt := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	fs, _ := ProbeTLS(context.Background(), tgt, opts(rules.General))
	certs := byDetector(fs, "live.tls.cert")
	if len(certs) == 0 {
		t.Fatal("no cert findings")
	}
	subj := certs[0].Attrs["subject"]
	// Stored exactly as the certificate parser renders it (RFC 2253, which
	// backslash-escapes '<' and '>' but leaves them in place): escaping for
	// HTML is the report's job.
	if subj != keyparse.FromCert(leaf).Subject {
		t.Errorf("subject attr = %q, want %q", subj, keyparse.FromCert(leaf).Subject)
	}
	for _, s := range []string{"</script", "<img src=x onerror=alert(1)"} {
		if !strings.Contains(subj, s) {
			t.Errorf("subject attr %q lacks %q", subj, s)
		}
	}
	if certs[0].Evidence != finding.Redact(subj) {
		t.Errorf("evidence = %q", certs[0].Evidence)
	}
}

// rsaCert is a self-signed RSA-2048 server certificate (TLS_RSA_* suites
// need an RSA key).
func rsaCert(t *testing.T) tls.Certificate {
	t.Helper()
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "rsa.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestProbeTLSRSAKeyTransport(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{
		Certificates: []tls.Certificate{rsaCert(t)},
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
	})
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, tgt.Addr())
	kex := byDetector(fs, "live.tls.kex")
	if len(kex) != 1 {
		t.Fatalf("kex = %+v (all: %+v)", kex, fs)
	}
	k := kex[0]
	if k.Algorithm != "RSA" || k.KeySize != 2048 || k.Use != "key-exchange" || k.Control != "you" ||
		k.Attrs["pq"] != "none" || k.Attrs["version"] != "TLS1.2" || !strings.Contains(k.Evidence, "TLS_RSA_WITH_AES_128_GCM_SHA256") {
		t.Errorf("RSA kex = %+v", k)
	}
	if c := byDetector(fs, "live.tls.cert"); len(c) != 1 || c[0].Algorithm != "RSA" {
		t.Errorf("cert = %+v", c)
	}
}

// TestProbeTLSLegacyStallAfterSuccess: once a modern handshake has
// succeeded, a stall on a later (legacy) attempt does not discard the target;
// it is recorded as a timeout skip naming the probe (R24).
func TestProbeTLSLegacyStallAfterSuccess(t *testing.T) {
	srv := tlsServer(t, &tls.Config{})
	stall, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	t.Cleanup(func() {
		stall.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, err := stall.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()

	// The order is 1.3, 1.2, the two PQ hybrids, classical, then 1.0 and
	// 1.1: dials 6 and 7 are the legacy attempts, and they go to the staller.
	calls := 0
	o := ProbeOptions{Timeout: 300 * time.Millisecond, Profile: rules.General}
	o.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		calls++
		addr := srv.Addr()
		if calls >= 6 {
			addr = stall.Addr().String()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	start := time.Now()
	fs, skips := ProbeTLS(context.Background(), srv, o)
	if el := time.Since(start); el > 3*time.Second {
		t.Errorf("took %v", el)
	}
	if calls != 7 {
		t.Errorf("dials = %d, want 7", calls)
	}
	// The probe goes on, but each stalled attempt is recorded as unknown.
	checkSkips(t, skips, srv.Addr(), "timeout", "timeout")
	for i, v := range []string{"TLS1.0", "TLS1.1"} {
		if want := v + " probe timed out after success; result unknown"; skips[i].Detail != want {
			t.Errorf("skip[%d].Detail = %q, want %q", i, skips[i].Detail, want)
		}
	}
	if len(byAlg(fs, "X25519MLKEM768")) != 1 || len(byDetector(fs, "live.tls.kex")) != 1 ||
		len(byDetector(fs, "live.tls.cert")) != 2 || len(byDetector(fs, "live.tls.version")) != 0 {
		t.Errorf("findings = %+v", fs)
	}
}

func TestProbeTLSCallerContextDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := opts(rules.General)
	o.Dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed with a finished context")
		return nil, errors.New("unreachable")
	}
	tgt := Target{Host: "h.example", Port: 443, Proto: "tls"}
	fs, skips := ProbeTLS(ctx, tgt, o)
	if len(fs) != 0 {
		t.Errorf("findings = %+v", fs)
	}
	checkSkips(t, skips, tgt.Addr(), "timeout")
}

// kexOnly returns the single live.tls.kex finding.
func kexOnly(t *testing.T, fs []finding.Finding) finding.Finding {
	t.Helper()
	kex := byDetector(fs, "live.tls.kex")
	if len(kex) != 1 {
		t.Fatalf("kex findings = %+v (all: %+v)", kex, fs)
	}
	return kex[0]
}

func TestProbeTLSKexLegacyOnlyServer(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, CurvePreferences: classicalGroups})
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, tgt.Addr())
	k := kexOnly(t, fs)
	if k.Algorithm != "X25519" || k.Attrs["pq"] != "none" || k.Attrs["version"] != "TLS1.1" {
		t.Errorf("kex = %+v", k)
	}
	if v := byDetector(fs, "live.tls.version"); len(v) != 2 {
		t.Errorf("version findings = %+v", v)
	}
}

func TestProbeTLSRSAKeyTransportTLS10(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{
		Certificates: []tls.Certificate{rsaCert(t)},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, tgt.Addr())
	k := kexOnly(t, fs)
	if k.Algorithm != "RSA" || k.KeySize != 2048 || k.Attrs["pq"] != "none" || k.Attrs["version"] != "TLS1.0" {
		t.Errorf("kex = %+v", k)
	}
	if v := byAlg(fs, "TLS1.0"); len(v) != 1 {
		t.Errorf("TLS1.0 finding missing: %+v", fs)
	}
}

func TestProbeTLSKexTLS12ECDHE(t *testing.T) {
	tgt := tlsServer(t, &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: classicalGroups})
	fs, skips := ProbeTLS(context.Background(), tgt, opts(rules.General))
	checkSkips(t, skips, tgt.Addr())
	k := kexOnly(t, fs)
	if k.Algorithm != "X25519" || k.Curve != "X25519" || k.Use != "key-exchange" ||
		k.Attrs["pq"] != "none" || k.Attrs["version"] != "TLS1.2" {
		t.Errorf("kex = %+v", k)
	}
	if len(byDetector(fs, "live.tls.pq")) != 0 {
		t.Errorf("PQ finding from a TLS 1.2 server: %+v", fs)
	}
}

// TestProbeTLSCertTextSanitized: a server picks its certificate's subject and
// SANs; control and invisible characters in them are escaped before they
// reach evidence or attributes, and each attribute is bounded.
func TestProbeTLSCertTextSanitized(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "a\x1b[31m\r\nFAKE ROW\u202e", Organization: []string{strings.Repeat("o", 3000)}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"x\x1b]0;pwned\x07.example", "b\r\nc.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	tgt := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{cert}})
	fs, _ := ProbeTLS(context.Background(), tgt, opts(rules.General))
	certs := byDetector(fs, "live.tls.cert")
	if len(certs) == 0 {
		t.Fatal("no cert findings")
	}
	c := certs[0]
	for name, v := range map[string]string{"evidence": c.Evidence, "subject": c.Attrs["subject"],
		"issuer": c.Attrs["issuer"], "sans": c.Attrs["sans"]} {
		for _, r := range v {
			if r < 0x20 || r == 0x7f || r == '\u202e' {
				t.Errorf("%s keeps %U: %q", name, r, v)
			}
		}
		if len(v) > maxCertText+len("…") {
			t.Errorf("%s is %d bytes", name, len(v))
		}
	}
	if !strings.Contains(c.Attrs["sans"], `\x1b]0;pwned`) {
		t.Errorf("sans = %q", c.Attrs["sans"])
	}
}
