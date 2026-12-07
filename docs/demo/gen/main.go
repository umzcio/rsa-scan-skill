// Command gen turns a code-only scan of the synthetic demo tree (docs/demo/app)
// into the demo inventory and its baseline (docs/demo/*.cbom.json) used for the
// README screenshots. Every host, path and certificate it adds is synthetic:
// example.com and example.org names and RFC 5737 addresses. See
// docs/demo/README.md for the full regeneration steps.
//
//	go run ./docs/demo/gen <code.cbom.json> <demo.cbom.json> <demo-baseline.cbom.json>
package main

import (
	"fmt"
	"os"
	"slices"
	"time"

	"rsascan/internal/cbom"
	"rsascan/internal/finding"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func cert(path, subject, issuer, notAfter, alg string, size int, curve, sig, fp string, ctl finding.Control, isCA bool, sans string) finding.Finding {
	return finding.Finding{
		Surface: "live", Path: path, Algorithm: alg, KeySize: size, Curve: curve,
		Use: "certificate", Control: ctl, Detector: "live.tls.cert", Evidence: subject,
		Attrs: map[string]string{
			"subject": subject, "issuer": issuer, "notAfter": notAfter,
			"isCA": fmt.Sprint(isCA), "sigAlgorithm": sig, "fingerprint": fp, "sans": sans,
		},
	}
}

func live() ([]finding.Finding, []finding.Skip, []string) {
	var f []finding.Finding
	// api.example.com:443 — TLS 1.3, no post-quantum hybrid, RSA leaf.
	f = append(f,
		finding.Finding{Surface: "live", Path: "api.example.com:443", Algorithm: "X25519", Curve: "X25519",
			Use: "key-exchange", Control: "you", Detector: "live.tls.kex",
			Evidence: "negotiated key exchange X25519 (TLS1.3)",
			Attrs:    map[string]string{"version": "TLS1.3", "pq": "none"}},
		cert("api.example.com:443", "CN=api.example.com", "CN=Example Issuing CA R2,O=Example Trust Services,C=US",
			"2027-03-14T23:59:59Z", "RSA", 2048, "", "SHA256-RSA", "SHA256:q3Vn0mJx9cT4eWkP2bLr7sYdA1hFz8uGiKoN5vXwEcM",
			"you", false, "api.example.com"),
		cert("api.example.com:443", "CN=Example Issuing CA R2,O=Example Trust Services,C=US", "CN=Example Root CA,O=Example Trust Services,C=US",
			"2031-09-30T23:59:59Z", "RSA", 4096, "", "SHA384-RSA", "SHA256:Lk2cWv9rT0pXa7mQe4sHn1bYuJ6dFg3zR8oKiC5vNwE",
			"ca", true, ""),
	)
	// www.example.org:443 — accepts the hybrid post-quantum group.
	f = append(f,
		finding.Finding{Surface: "live", Path: "www.example.org:443", Algorithm: "X25519MLKEM768",
			Use: "key-exchange", Control: "you", Detector: "live.tls.pq",
			Evidence: "TLS 1.3 key exchange X25519MLKEM768 accepted",
			Attrs:    map[string]string{"version": "TLS1.3"}},
		finding.Finding{Surface: "live", Path: "www.example.org:443", Algorithm: "X25519", Curve: "X25519",
			Use: "key-exchange", Control: "you", Detector: "live.tls.kex",
			Evidence: "negotiated key exchange X25519 (TLS1.3)",
			Attrs:    map[string]string{"version": "TLS1.3"}},
		cert("www.example.org:443", "CN=www.example.org", "CN=Example Issuing CA E1,O=Example Trust Services,C=US",
			"2027-02-01T23:59:59Z", "ECDSA", 0, "P-256", "ECDSA-SHA256", "SHA256:Zx4pB7nRt2kWq9vLm0cYe5sHj8dGa3fUo6iNb1rTwKs",
			"you", false, "www.example.org,example.org"),
	)
	// 192.0.2.10:22 — OpenSSH offering the ML-KEM hybrid; Ed25519 and RSA host keys.
	offeredKex := "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
	offeredHK := "ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
	banner := "SSH-2.0-OpenSSH_10.0"
	ssh := func(alg, curve, use, det, ev, offered string) finding.Finding {
		return finding.Finding{Surface: "live", Path: "192.0.2.10:22", Algorithm: alg, Curve: curve,
			Use: finding.Use(use), Control: "you", Detector: det, Evidence: ev,
			Attrs: map[string]string{"banner": banner, "offered": offered}}
	}
	f = append(f,
		ssh("X25519MLKEM768", "", "key-exchange", "live.ssh.kex", "kex: mlkem768x25519-sha256", offeredKex),
		ssh("SNTRUP761X25519", "", "key-exchange", "live.ssh.kex", "kex: sntrup761x25519-sha512", offeredKex),
		ssh("EdDSA", "Ed25519", "signature", "live.ssh.hostkey", "host key: ssh-ed25519", offeredHK),
		ssh("RSA", "", "signature", "live.ssh.hostkey", "host key: rsa-sha2-512", offeredHK),
	)
	nd := "finite-field DHE, SSLv3 and cipher-suite enumeration are not tested in v1"
	skips := []finding.Skip{
		{Path: "api.example.com:443", Reason: "not-detectable-v1", Detail: nd},
		{Path: "www.example.org:443", Reason: "not-detectable-v1", Detail: nd},
		{Path: "192.0.2.20:443", Reason: "timeout", Detail: "dial tcp 192.0.2.20:443: i/o timeout"},
		{Path: "192.0.2.20:443", Reason: "not-detectable-v1", Detail: nd},
	}
	return f, skips, []string{"api.example.com:443", "www.example.org:443", "192.0.2.10:22"}
}

func local() ([]finding.Finding, []finding.Skip, int) {
	f := []finding.Finding{
		{Surface: "local", Path: "/home/demo/.ssh/id_rsa", Algorithm: "RSA", KeySize: 3072,
			Line: 1, Use: "key-material", Control: "you", Detector: "local.ssh.private-key", Evidence: "-----BEGIN OPENSSH PRIVATE KEY-----",
			Attrs: map[string]string{"fingerprint": "SHA256:Hb5tY2qLw8mPz0cXe3kVn7sRj1dGa9fUo4iNb6rTwQe"}},
		{Surface: "local", Path: "/home/demo/.ssh/authorized_keys", Line: 1, Algorithm: "EdDSA", Curve: "Ed25519",
			Use: "key-material", Control: "you", Detector: "local.ssh.authorized-keys", Evidence: "ssh public key",
			Attrs: map[string]string{"fingerprint": "SHA256:Pq7rWv2nT9kXa4mLe0sHc1bYuJ8dFg5zR3oKiC6vNwB"}},
		{Surface: "local", Path: "/home/demo/.ssh/known_hosts", Line: 1, Algorithm: "ECDSA", Curve: "P-256",
			Use: "key-material", Control: "you", Detector: "local.ssh.known-hosts", Evidence: "ssh public key",
			Attrs: map[string]string{"fingerprint": "SHA256:Mn3bV8cXz1qWe6rTy0uIo4pAs9dFg2hJk5lZx7cVbNm"}},
		{Surface: "local", Path: "/etc/nginx/certs/api.example.com.crt", Algorithm: "RSA", KeySize: 2048,
			Use: "certificate", Control: "you", Detector: "local.key.certificate", Line: 1, Evidence: "-----BEGIN CERTIFICATE-----",
			Attrs: map[string]string{"subject": "CN=api.example.com", "issuer": "CN=Example Issuing CA R2,O=Example Trust Services,C=US",
				"notAfter": "2027-03-14T23:59:59Z", "isCA": "false", "sigAlgorithm": "SHA256-RSA",
				"fingerprint": "SHA256:q3Vn0mJx9cT4eWkP2bLr7sYdA1hFz8uGiKoN5vXwEcM"}},
	}
	// A few OS trust-store roots: vendor-controlled, shown collapsed.
	for _, r := range []struct {
		cn, alg, curve string
		size           int
	}{
		{"Example Root CA", "RSA", "", 4096},
		{"Example Global Root G2", "RSA", "", 2048},
		{"Example ECC Root E1", "ECDSA", "P-384", 0},
	} {
		subj := "CN=" + r.cn + ",O=Example Trust Services,C=US"
		f = append(f, finding.Finding{Surface: "local", Path: "store:/etc/ssl/certs/ca-certificates.crt", Algorithm: r.alg,
			KeySize: r.size, Curve: r.curve, Use: "certificate", Control: "vendor", Detector: "local.truststore",
			Evidence: subj,
			Attrs: map[string]string{"subject": subj, "issuer": subj, "notAfter": "2038-01-15T12:00:00Z", "isCA": "true",
				"sigAlgorithm": map[string]string{"RSA": "SHA256-RSA", "ECDSA": "ECDSA-SHA384"}[r.alg]}})
	}
	skips := []finding.Skip{
		{Path: "/etc/ssh/ssh_host_ed25519_key", Reason: "needs-elevation", Detail: "permission denied; rerun elevated"},
		{Path: "/etc/ssh/ssh_host_rsa_key", Reason: "needs-elevation", Detail: "permission denied; rerun elevated"},
	}
	return f, skips, 9
}

// Build adds the synthetic machine, local and live findings to a code-only
// scan of docs/demo/app, and returns the demo inventory and a baseline from
// one month earlier.
func Build(s finding.Scan) (demo, base finding.Scan) {
	s.Host, s.OS, s.Arch, s.ScannerVersion = "demo-host", "linux", "amd64", "dev"
	s.StartedAt = time.Date(2026, 12, 6, 15, 4, 0, 0, time.UTC)
	s.FinishedAt = s.StartedAt.Add(41 * time.Second)
	s.Scope = []string{"code:/srv/demo-app", "local"}
	s.Findings = slices.Clone(s.Findings)
	s.Coverage.Skipped = slices.Clone(s.Coverage.Skipped)
	s.Coverage.TargetsOK = slices.Clone(s.Coverage.TargetsOK)

	lf, ls, lread := local()
	s.Findings = append(s.Findings, lf...)
	s.Coverage.Skipped = append(s.Coverage.Skipped, ls...)
	s.Coverage.FilesRead += lread

	vf, vs, ok := live()
	for _, t := range []string{"api.example.com:443", "www.example.org:443", "192.0.2.10:22", "192.0.2.20:443"} {
		s.Scope = append(s.Scope, "live:"+t)
	}
	s.Findings = append(s.Findings, vf...)
	s.Coverage.Skipped = append(s.Coverage.Skipped, vs...)
	s.Coverage.TargetsOK = append(s.Coverage.TargetsOK, ok...)
	finding.AssignIDs(s.Findings)

	// Baseline, one month earlier: the gateway had no TLS config yet, a legacy
	// DSA signer existed, and www.example.org allowed TLS 1.0 without the PQ hybrid.
	base = s
	base.StartedAt = time.Date(2026, 11, 6, 15, 2, 0, 0, time.UTC)
	base.FinishedAt = base.StartedAt.Add(39 * time.Second)
	base.Findings = nil
	for _, f := range s.Findings {
		switch {
		case f.Path == "services/gateway/tls.go":
			continue // new since the baseline
		case f.Path == "www.example.org:443" && f.Detector == "live.tls.pq":
			continue
		case f.Path == "www.example.org:443" && f.Detector == "live.tls.kex":
			f.Attrs = map[string]string{"version": "TLS1.3", "pq": "none"}
		}
		f.ID = ""
		base.Findings = append(base.Findings, f)
	}
	base.Findings = append(base.Findings,
		finding.Finding{Surface: "code", Path: "services/api/auth/legacy_sign.py", Line: 12, Algorithm: "DSA",
			Use: "signature", Control: "you", Detector: "code.python.dsa-generate",
			Evidence: "key = dsa.generate_private_key(key_size=2048)", KeySize: 2048},
		finding.Finding{Surface: "live", Path: "www.example.org:443", Algorithm: "TLS1.0", Use: "protocol",
			Control: "you", Detector: "live.tls.version", Evidence: "server accepted TLS 1.0",
			Attrs: map[string]string{"version": "TLS1.0"}},
	)
	finding.AssignIDs(base.Findings)
	return s, base
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: go run ./docs/demo/gen <code.cbom.json> <demo.cbom.json> <demo-baseline.cbom.json>")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	must(err)
	s, err := cbom.Unmarshal(b)
	must(err)
	demo, base := Build(s)
	for _, w := range []struct {
		path string
		scan finding.Scan
	}{{os.Args[2], demo}, {os.Args[3], base}} {
		out, err := cbom.Marshal(w.scan)
		must(err)
		must(os.WriteFile(w.path, out, 0o644))
	}
}
