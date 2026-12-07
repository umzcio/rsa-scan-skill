package rules

import (
	"os"
	"reflect"
	"regexp"
	"slices"
	"testing"

	"rsascan/internal/finding"
)

func mustLoad(t *testing.T) *Rules {
	t.Helper()
	r, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return r
}

func TestLoad(t *testing.T) {
	r := mustLoad(t)
	if r.Version != "2026.12.1" {
		t.Errorf("Version = %q, want 2026.12.1", r.Version)
	}
	for _, id := range []string{"nist-ir-8547", "nsa-cnsa2-algorithms", "nsa-cnsa2-faq", "nsa-pp-26-4956"} {
		if r.Source(id) == nil {
			t.Errorf("source %q missing", id)
		}
	}
}

func TestClassify(t *testing.T) {
	r := mustLoad(t)
	tests := []struct {
		name string
		f    finding.Finding
		p    Profile
		// checks; zero values are checked too unless noted
		sev       Severity
		passes    bool
		qv        bool
		weak      bool
		failsBy   []int
		category  string
		hasSource string // optional
		note      string // checked when non-empty; otherwise Note must be empty
	}{
		{
			name: "RSA-2048 certificate you general",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "certificate", Control: "you", Detector: "live.tls.cert"},
			p:    General, sev: Medium, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "known_hosts entry is low",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 3072, Use: "key-material", Control: "you", Detector: "local.ssh.known-hosts"},
			p:    General, sev: Low, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "RSA-1024 is weak today",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 1024, Use: "certificate", Control: "you", Detector: "live.tls.cert"},
			p:    General, sev: High, qv: true, weak: true, failsBy: []int{2030, 2035},
		},
		{
			name: "X25519 key exchange you general",
			f:    finding.Finding{Algorithm: "ECDH", Curve: "X25519", Use: "key-exchange", Control: "you", Detector: "live.tls.kex"},
			p:    General, sev: Critical, qv: true, failsBy: []int{2030, 2035}, hasSource: "nsa-pp-26-4956",
		},
		{
			name: "X25519 key exchange you cnsa2 live.tls",
			f:    finding.Finding{Algorithm: "ECDH", Curve: "X25519", Use: "key-exchange", Control: "you", Detector: "live.tls.kex"},
			p:    CNSA2, sev: Critical, qv: true, failsBy: []int{2033}, category: "web",
		},
		{
			name: "bare X25519 algorithm name",
			f:    finding.Finding{Algorithm: "X25519", Use: "key-exchange", Control: "you", Detector: "live.ssh.kex"},
			p:    CNSA2, sev: Critical, qv: true, failsBy: []int{2030}, category: "network",
		},
		{
			name: "X25519MLKEM768 general passes",
			f:    finding.Finding{Algorithm: "X25519MLKEM768", Use: "key-exchange", Control: "you", Detector: "live.tls.pq"},
			p:    General, sev: Info, passes: true,
		},
		{
			name: "X25519MLKEM768 cnsa2 does not pass",
			f:    finding.Finding{Algorithm: "X25519MLKEM768", Use: "key-exchange", Control: "you", Detector: "live.tls.pq"},
			p:    CNSA2, sev: Medium, failsBy: []int{2033}, category: "web",
		},
		{
			name: "SecP256r1MLKEM768 general passes",
			f:    finding.Finding{Algorithm: "SecP256r1MLKEM768", Use: "key-exchange", Control: "you", Detector: "live.tls.pq"},
			p:    General, sev: Info, passes: true,
		},
		{
			name: "SecP256r1MLKEM768 cnsa2 does not pass",
			f:    finding.Finding{Algorithm: "SecP256r1MLKEM768", Use: "key-exchange", Control: "you", Detector: "live.tls.pq"},
			p:    CNSA2, sev: Medium, failsBy: []int{2033}, category: "web",
		},
		{
			name: "SNTRUP761X25519 general passes",
			f:    finding.Finding{Algorithm: "SNTRUP761X25519", Use: "key-exchange", Control: "you", Detector: "live.ssh.kex"},
			p:    General, sev: Info, passes: true,
		},
		{
			name: "SNTRUP761X25519 cnsa2 does not pass",
			f:    finding.Finding{Algorithm: "SNTRUP761X25519", Use: "key-exchange", Control: "you", Detector: "live.ssh.kex"},
			p:    CNSA2, sev: Medium, failsBy: []int{2030}, category: "network",
		},
		{
			name: "SecP384r1MLKEM1024 cnsa2 passes",
			f:    finding.Finding{Algorithm: "SecP384r1MLKEM1024", Use: "key-exchange", Control: "you", Detector: "live.tls.pq"},
			p:    CNSA2, sev: Info, passes: true, category: "web",
		},
		{
			// NIST IR 8547 final (Oct 2026) deprecates every strength after
			// 2030; the brief's [2035] came from the 2024 draft.
			name: "ECDSA P-384 signature general",
			f:    finding.Finding{Algorithm: "ECDSA", Curve: "P-384", Use: "signature", Control: "you", Detector: "code.go.ecdsa-sign"},
			p:    General, sev: Medium, qv: true, failsBy: []int{2030, 2035},
		},
		{
			// R9: CNSA 1.0 algorithms do not pass cnsa2; they carry an interim note.
			name: "ECDH P-384 cnsa2 is CNSA 1.0 interim only",
			f:    finding.Finding{Algorithm: "ECDH", Curve: "P-384", Use: "key-exchange", Control: "you", Detector: "live.tls.kex"},
			p:    CNSA2, sev: Critical, qv: true, failsBy: []int{2033}, category: "web",
			note: "CNSA 1.0 interim — allowed until 2033",
		},
		{
			name: "RSA-3072 cnsa2 is CNSA 1.0 interim only",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 3072, Use: "certificate", Control: "you", Detector: "live.ssh.hostkey"},
			p:    CNSA2, sev: Medium, qv: true, failsBy: []int{2030}, category: "network",
			note: "CNSA 1.0 interim — allowed until 2030",
		},
		{
			name: "RSA-2048 cnsa2 has no interim note",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "certificate", Control: "you", Detector: "live.tls.cert"},
			p:    CNSA2, sev: Medium, qv: true, failsBy: []int{2033}, category: "web",
		},
		{
			name: "ECDSA P-384 general has no interim note",
			f:    finding.Finding{Algorithm: "ECDSA", Curve: "P-384", Use: "signature", Control: "you", Detector: "live.tls.cert"},
			p:    General, sev: Medium, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "LMS signing passes cnsa2",
			f:    finding.Finding{Algorithm: "LMS", Use: "signature", Control: "you", Detector: "local.keychain.codesign"},
			p:    CNSA2, sev: Info, passes: true, category: "signing",
		},
		{
			name: "XMSS signing passes general",
			f:    finding.Finding{Algorithm: "XMSS", Use: "signature", Control: "you", Detector: "code.go.firmware-sign"},
			p:    General, sev: Info, passes: true,
		},
		{
			name: "Ed25519 SSH host key",
			f:    finding.Finding{Algorithm: "EdDSA", Curve: "Ed25519", Use: "signature", Control: "you", Detector: "live.ssh.hostkey"},
			p:    General, sev: Medium, qv: true, failsBy: []int{2030, 2035}, hasSource: "nsa-pp-26-4956",
		},
		{
			name: "RSA codesign identity is long-lived",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you", Detector: "local.keychain.codesign"},
			p:    General, sev: High, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "RSA codesign under cnsa2 maps to signing",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 3072, Use: "signature", Control: "you", Detector: "local.keychain.codesign"},
			p:    CNSA2, sev: High, qv: true, failsBy: []int{2030}, category: "signing",
			note: "CNSA 1.0 interim — allowed until 2030",
		},
		{
			name: "CA certificate is long-lived",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 4096, Use: "certificate", Control: "you", Detector: "local.cert-file", Attrs: map[string]string{"isCA": "true"}},
			p:    General, sev: High, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "vendor-controlled key exchange is capped at low",
			f:    finding.Finding{Algorithm: "ECDH", Curve: "P-256", Use: "key-exchange", Control: "vendor", Detector: "local.app-bundle"},
			p:    General, sev: Low, qv: true, failsBy: []int{2030, 2035}, hasSource: "nsa-pp-26-4956",
		},
		{
			name: "vendor-controlled weak cert is capped at low",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 1024, Use: "certificate", Control: "vendor", Detector: "live.tls.cert"},
			p:    General, sev: Low, qv: true, weak: true, failsBy: []int{2030, 2035},
		},
		{
			name: "trust-store root is info",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "certificate", Control: "vendor", Detector: "local.truststore"},
			p:    General, sev: Info, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "trust-store root cnsa2 maps to os",
			f:    finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "certificate", Control: "vendor", Detector: "local.truststore"},
			p:    CNSA2, sev: Info, qv: true, failsBy: []int{2033}, category: "os",
		},
		{
			name: "dependency use is low",
			f:    finding.Finding{Algorithm: "RSA", Use: "dependency", Control: "you", Detector: "code.dep.node-rsa"},
			p:    General, sev: Low, qv: true, failsBy: []int{2030, 2035},
		},
		{
			name: "config mention is low and maps to other",
			f:    finding.Finding{Algorithm: "RSA", Use: "config", Control: "you", Detector: "code.config.jwt"},
			p:    CNSA2, sev: Low, qv: true, failsBy: []int{2033}, category: "other",
		},
		{
			name: "SHA-1 signed certificate is weak today",
			f:    finding.Finding{Algorithm: "ECDSA", Curve: "P-384", Use: "certificate", Control: "you", Detector: "live.tls.cert", Attrs: map[string]string{"sigAlgorithm": "ECDSA-SHA1"}},
			p:    General, sev: High, qv: true, weak: true, failsBy: []int{2030, 2035},
		},
		{
			name: "MD5 signature on a passing ML-DSA cert stops it passing",
			f:    finding.Finding{Algorithm: "ML-DSA", KeySize: 65, Use: "certificate", Control: "you", Detector: "live.tls.cert", Attrs: map[string]string{"sigAlgorithm": "md5WithRSAEncryption"}},
			p:    General, sev: High, weak: true, failsBy: []int{2030},
		},
		{
			name: "TLS 1.0 accepted is weak today",
			f:    finding.Finding{Algorithm: "TLS1.0", Use: "protocol", Control: "you", Detector: "live.tls.version"},
			p:    General, sev: High, weak: true, failsBy: []int{2030},
		},
		{
			name: "ML-KEM-1024 cnsa2 passes",
			f:    finding.Finding{Algorithm: "ML-KEM", KeySize: 1024, Use: "key-exchange", Control: "you", Detector: "code.go.mlkem"},
			p:    CNSA2, sev: Info, passes: true, category: "other",
		},
		{
			name: "ML-KEM-768 cnsa2 does not pass",
			f:    finding.Finding{Algorithm: "ML-KEM", Attrs: map[string]string{"paramSet": "ML-KEM-768"}, Use: "key-exchange", Control: "you", Detector: "code.go.mlkem"},
			p:    CNSA2, sev: Medium, failsBy: []int{2033}, category: "other",
		},
		{
			name: "SLH-DSA general passes",
			f:    finding.Finding{Algorithm: "SLH-DSA", Use: "signature", Control: "you", Detector: "code.go.slhdsa"},
			p:    General, sev: Info, passes: true,
		},
		{
			name: "SLH-DSA is not a CNSA 2.0 algorithm",
			f:    finding.Finding{Algorithm: "SLH-DSA", Use: "signature", Control: "you", Detector: "code.go.slhdsa"},
			p:    CNSA2, sev: Medium, failsBy: []int{2033}, category: "other",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := r.Classify(tt.f, tt.p)
			if c.Severity != tt.sev {
				t.Errorf("Severity = %q, want %q", c.Severity, tt.sev)
			}
			if c.Passes != tt.passes {
				t.Errorf("Passes = %v, want %v", c.Passes, tt.passes)
			}
			if c.QuantumVulnerable != tt.qv {
				t.Errorf("QuantumVulnerable = %v, want %v", c.QuantumVulnerable, tt.qv)
			}
			if c.WeakToday != tt.weak {
				t.Errorf("WeakToday = %v, want %v", c.WeakToday, tt.weak)
			}
			if !reflect.DeepEqual(c.FailsBy, tt.failsBy) && !(len(c.FailsBy) == 0 && len(tt.failsBy) == 0) {
				t.Errorf("FailsBy = %v, want %v", c.FailsBy, tt.failsBy)
			}
			if c.CNSACategory != tt.category {
				t.Errorf("CNSACategory = %q, want %q", c.CNSACategory, tt.category)
			}
			if c.Note != tt.note {
				t.Errorf("Note = %q, want %q", c.Note, tt.note)
			}
			if tt.hasSource != "" && !slices.Contains(c.Sources, tt.hasSource) {
				t.Errorf("Sources = %v, want to contain %q", c.Sources, tt.hasSource)
			}
			if len(c.Sources) == 0 {
				t.Errorf("Sources empty")
			}
			if !c.Passes || c.QuantumVulnerable || c.WeakToday {
				if c.Replacement == "" {
					t.Errorf("Replacement empty for a finding that needs one")
				}
			}
		})
	}
}

func TestSourcesPerProfile(t *testing.T) {
	r := mustLoad(t)
	f := finding.Finding{Algorithm: "ECDSA", Curve: "P-384", Use: "signature", Control: "you", Detector: "live.tls.cert"}
	if c := r.Classify(f, General); slices.Contains(c.Sources, "nsa-pp-26-4956") {
		t.Errorf("P-384 is not on the PP-26-4956 flag list; Sources = %v", c.Sources)
	}
	if c := r.Classify(f, CNSA2); !slices.Contains(c.Sources, "nsa-cnsa2-faq") {
		t.Errorf("cnsa2 classification should cite the CNSA 2.0 FAQ; Sources = %v", c.Sources)
	}
	if c := r.Classify(f, General); slices.Contains(c.Sources, "nsa-cnsa2-faq") {
		t.Errorf("general classification should not cite CNSA; Sources = %v", c.Sources)
	}
}

func TestReplacementByProfileAndUse(t *testing.T) {
	r := mustLoad(t)
	kex := finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "key-exchange", Control: "you", Detector: "live.tls.kex"}
	sig := finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you", Detector: "live.tls.cert"}
	if got := r.Classify(kex, General).Replacement; !regexp.MustCompile(`ML-KEM`).MatchString(got) {
		t.Errorf("RSA key exchange general replacement = %q", got)
	}
	if got := r.Classify(sig, General).Replacement; !regexp.MustCompile(`ML-DSA`).MatchString(got) {
		t.Errorf("RSA signature general replacement = %q", got)
	}
	if got := r.Classify(kex, CNSA2).Replacement; !regexp.MustCompile(`ML-KEM-1024`).MatchString(got) {
		t.Errorf("RSA key exchange cnsa2 replacement = %q", got)
	}
	pass := finding.Finding{Algorithm: "X25519MLKEM768", Use: "key-exchange", Control: "you", Detector: "live.tls.pq"}
	if got := r.Classify(pass, General).Replacement; got != "" {
		t.Errorf("passing finding replacement = %q, want empty", got)
	}
}

func TestUnknownAlgorithm(t *testing.T) {
	r := mustLoad(t)
	c := r.Classify(finding.Finding{Algorithm: "Blowfish", Use: "encryption", Control: "you", Detector: "code.go.x"}, General)
	if c.Passes || c.QuantumVulnerable || c.WeakToday || len(c.FailsBy) != 0 {
		t.Errorf("unknown algorithm classified as %+v", c)
	}
	if c.Severity != Low {
		t.Errorf("unknown algorithm Severity = %q, want low", c.Severity)
	}
}

func TestCNSACategoryMapping(t *testing.T) {
	r := mustLoad(t)
	for det, want := range map[string]string{
		"live.tls.version":         "web",
		"live.tls.cert":            "web",
		"live.ssh.kex":             "network",
		"live.ssh.hostkey":         "network",
		"local.ssh.known-hosts":    "network",
		"local.keychain.codesign":  "signing",
		"local.truststore":         "os",
		"code.config.nginx":        "web",
		"code.config.openvpn":      "network",
		"code.config.sshd":         "network",
		"code.config.jwt":          "other",
		"code.python.rsa-generate": "other",
	} {
		f := finding.Finding{Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you", Detector: det}
		if got := r.Classify(f, CNSA2).CNSACategory; got != want {
			t.Errorf("%s: category = %q, want %q", det, got, want)
		}
		if got := r.Classify(f, General).CNSACategory; got != "" {
			t.Errorf("%s: general category = %q, want empty", det, got)
		}
	}
}

// The CNSA 1 January 2027 milestone is a procurement note only, and NIST
// years are 2030 and 2035: no finding may fail by 2027.
func TestNo2027FailsBy(t *testing.T) {
	r := mustLoad(t)
	for _, a := range r.Algorithms {
		for _, use := range []finding.Use{"key-exchange", "signature", "certificate", "protocol"} {
			for _, p := range []Profile{General, CNSA2} {
				for _, det := range []string{"live.tls.kex", "live.ssh.kex", "local.keychain.codesign", "local.truststore", "code.go.x"} {
					c := r.Classify(finding.Finding{Algorithm: a.Name, KeySize: 1024, Use: use, Control: "you", Detector: det}, p)
					if slices.Contains(c.FailsBy, 2027) {
						t.Errorf("%s/%s/%s/%s: FailsBy contains 2027", a.Name, use, p, det)
					}
					if p == General {
						for _, y := range c.FailsBy {
							if y != 2030 && y != 2035 {
								t.Errorf("%s/%s general: FailsBy has %d", a.Name, use, y)
							}
						}
					}
				}
			}
		}
	}
	if r.CNSA2.ProcurementNote.Date != "2027-01-01" {
		t.Errorf("procurement note date = %q", r.CNSA2.ProcurementNote.Date)
	}
}

func TestParseProfile(t *testing.T) {
	for in, want := range map[string]Profile{"": General, "general": General, "cnsa2": CNSA2} {
		got, err := ParseProfile(in)
		if err != nil || got != want {
			t.Errorf("ParseProfile(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ParseProfile("fips"); err == nil {
		t.Error(`ParseProfile("fips") succeeded, want error`)
	}
}

func TestNoBrokenWording(t *testing.T) {
	b, err := os.ReadFile("rules.json")
	if err != nil {
		t.Fatal(err)
	}
	if loc := regexp.MustCompile(`(?i)\bbroken\b`).FindIndex(b); loc != nil {
		t.Errorf("rules.json says %q at byte %d", b[loc[0]:loc[1]], loc[0])
	}
}

func TestLoadRejectsBadRules(t *testing.T) {
	cases := map[string]string{
		"unknown source":   `{"version":"x","sources":[],"algorithms":[{"name":"RSA","sources":["nope"]}],"cnsa2":{"defaultCategory":"other","categories":[{"id":"other","exclusiveBy":2033}]},"severity":[{"severity":"low"}]}`,
		"bad condition":    `{"version":"x","sources":[],"algorithms":[{"name":"RSA","weakToday":["keySize~1"]}],"cnsa2":{"defaultCategory":"other","categories":[{"id":"other","exclusiveBy":2033}]},"severity":[{"severity":"low"}]}`,
		"unknown category": `{"version":"x","sources":[],"algorithms":[],"cnsa2":{"defaultCategory":"nope","categories":[]},"severity":[{"severity":"low"}]}`,
		"no version":       `{"sources":[],"algorithms":[],"cnsa2":{"defaultCategory":"other","categories":[{"id":"other","exclusiveBy":2033}]},"severity":[{"severity":"low"}]}`,
		"bad severity":     `{"version":"x","sources":[],"algorithms":[],"cnsa2":{"defaultCategory":"other","categories":[{"id":"other","exclusiveBy":2033}]},"severity":[{"severity":"urgent"}]}`,
		"no catch-all":     `{"version":"x","sources":[],"algorithms":[],"cnsa2":{"defaultCategory":"other","categories":[{"id":"other","exclusiveBy":2033}]},"severity":[{"severity":"low","controlNot":"you"}]}`,
		"2027 in failsBy":  `{"version":"x","sources":[],"algorithms":[{"name":"RSA","general":{"failsBy":[2027]}}],"cnsa2":{"defaultCategory":"other","categories":[{"id":"other","exclusiveBy":2033}]},"severity":[{"severity":"low"}]}`,
	}
	for name, js := range cases {
		if _, err := parse([]byte(js)); err == nil {
			t.Errorf("%s: parse succeeded, want error", name)
		}
	}
}

func TestClassifyWithCategory(t *testing.T) {
	r := mustLoad(t)
	f := finding.Finding{Surface: "code", Algorithm: "RSA", KeySize: 3072, Use: "signature", Control: "you", Detector: "code.python.rsa-generate"}
	base := r.Classify(f, CNSA2)
	if base.CNSACategory != "other" || !slices.Equal(base.FailsBy, []int{2033}) {
		t.Fatalf("base = %+v", base)
	}
	if got := r.ClassifyWithCategory(f, CNSA2, ""); !reflect.DeepEqual(got, base) {
		t.Errorf("empty category differs from Classify: %+v", got)
	}
	got := r.ClassifyWithCategory(f, CNSA2, "network")
	if got.CNSACategory != "network" || !slices.Equal(got.FailsBy, []int{2030}) {
		t.Errorf("network override = %+v", got)
	}
	if got := r.ClassifyWithCategory(f, CNSA2, "bogus"); !reflect.DeepEqual(got, base) {
		t.Errorf("unknown category should be ignored: %+v", got)
	}
	g := r.Classify(f, General)
	if got := r.ClassifyWithCategory(f, General, "network"); !reflect.DeepEqual(got, g) {
		t.Errorf("general ignores category: %+v", got)
	}
}

func TestProcurementNote(t *testing.T) {
	r := mustLoad(t)
	if r.ProcurementNote(General) != "" || r.ProcurementNote(CNSA2) == "" {
		t.Error("procurement note only under cnsa2")
	}
}
