package cbom

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
)

func sampleScan() finding.Scan {
	uses := []finding.Use{"key-exchange", "encryption", "signature", "certificate", "protocol", "config", "dependency", "key-material"}
	var fs []finding.Finding
	for i, u := range uses {
		f := finding.Finding{
			Surface: "code", Path: "src/a/b" + string(rune('a'+i)) + ".py", Line: i + 1, Algorithm: "RSA",
			KeySize: 2048, Use: u, Control: "you", Detector: "code.python.rsa-generate",
			Evidence: "key = rsa.generate(\"x\")\ttab", Attrs: map[string]string{"library": "cryptography", "k:odd": "v"},
		}
		switch u {
		case "key-exchange":
			f.Algorithm, f.KeySize, f.Curve = "ECDH", 0, "P-256"
		case "dependency":
			f.Algorithm, f.KeySize, f.Line = "", 0, 0
		case "protocol":
			f.Algorithm, f.KeySize = "TLS1.0", 0
		case "certificate":
			f.Attrs["subject"], f.Attrs["issuer"], f.Attrs["notAfter"] = "CN=a", "CN=b", "2030-01-01T00:00:00Z"
		}
		fs = append(fs, f)
	}
	finding.AssignIDs(fs)
	return finding.Scan{
		ScannerVersion: "1.2.3", RulesVersion: "2026.12.1", Profile: "cnsa2", Host: "h", OS: "linux", Arch: "arm64",
		StartedAt:  time.Date(2026, 12, 6, 1, 2, 3, 456789, time.UTC),
		FinishedAt: time.Date(2026, 12, 6, 1, 2, 9, 1, time.UTC),
		Scope:      []string{"code:/a", "local"},
		Findings:   fs,
		Coverage: finding.Coverage{FilesRead: 7, TargetsOK: []string{"x"}, Skipped: []finding.Skip{
			{Path: "a", Reason: "binary"}, {Path: "b", Reason: "too-large", Detail: "9 MB"}, {Path: "c", Reason: "symlink"},
		}},
	}
}

func TestRoundTrip(t *testing.T) {
	s := sampleScan()
	b, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if !got.StartedAt.Equal(s.StartedAt) || !got.FinishedAt.Equal(s.FinishedAt) {
		t.Errorf("times: %v %v", got.StartedAt, got.FinishedAt)
	}
	got.StartedAt, got.FinishedAt = s.StartedAt, s.FinishedAt
	if !reflect.DeepEqual(got, s) {
		t.Errorf("round trip mismatch\n got %+v\nwant %+v", got, s)
	}
}

func TestCycloneDXShape(t *testing.T) {
	b, err := Marshal(sampleScan())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["bomFormat"] != "CycloneDX" || m["specVersion"] != "1.6" {
		t.Errorf("header: %v %v", m["bomFormat"], m["specVersion"])
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f-]{36}$`).MatchString(m["serialNumber"].(string)) {
		t.Errorf("serial %v", m["serialNumber"])
	}
	seen := map[string]bool{}
	comps := m["components"].([]any)
	if len(comps) != 8 {
		t.Fatalf("components %d", len(comps))
	}
	for _, c := range comps {
		c := c.(map[string]any)
		ref := c["bom-ref"].(string)
		if c["type"] != "cryptographic-asset" || ref == "" || seen[ref] {
			t.Errorf("bad component %v", c)
		}
		seen[ref] = true
	}
}

func TestPrimitive(t *testing.T) {
	cases := map[string]string{
		"RSA": "pke", "ECDSA": "signature", "ECDH": "key-agree", "EdDSA": "signature", "X25519": "key-agree",
		"DH": "key-agree", "DSA": "signature", "ML-KEM": "kem", "ML-DSA": "signature", "SLH-DSA": "signature",
		"X25519MLKEM768": "kem", "SecP384r1MLKEM1024": "kem", "SecP256r1MLKEM768": "kem", "SNTRUP761X25519": "kem",
		"LMS": "signature", "XMSS": "signature", "MD5": "hash", "SHA-1": "hash", "3DES": "block-cipher",
		"RC4": "stream-cipher", "AES": "block-cipher", "TLS1.0": "", "TLS1.1": "", "": "",
	}
	for alg, want := range cases {
		if got := primitive(finding.Finding{Algorithm: alg}); got != want {
			t.Errorf("primitive(%q) = %q, want %q", alg, got, want)
		}
	}
	if got := primitive(finding.Finding{Algorithm: "RSA", Use: "signature"}); got != "signature" {
		t.Errorf("RSA signature = %q", got)
	}
}

func marshalMap(t *testing.T, s finding.Scan) map[string]any {
	t.Helper()
	b, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestComponentShape(t *testing.T) {
	s := sampleScan()
	m := marshalMap(t, s)
	md := m["metadata"].(map[string]any)
	if md["component"].(map[string]any)["type"] != "device" || md["component"].(map[string]any)["name"] != "h" {
		t.Errorf("metadata.component = %v", md["component"])
	}
	tool := md["tools"].(map[string]any)["components"].([]any)[0].(map[string]any)
	if tool["type"] != "application" || tool["name"] != "rsa-scan" || tool["version"] != "1.2.3" {
		t.Errorf("tool = %v", tool)
	}
	wantAsset := map[finding.Use]string{
		"key-exchange": "algorithm", "encryption": "algorithm", "signature": "algorithm", "certificate": "certificate",
		"protocol": "protocol", "config": "algorithm", "dependency": "related-crypto-material", "key-material": "related-crypto-material",
	}
	for i, c := range m["components"].([]any) {
		c := c.(map[string]any)
		f := s.Findings[i]
		cp := c["cryptoProperties"].(map[string]any)
		if cp["assetType"] != wantAsset[f.Use] {
			t.Errorf("%s assetType = %v", f.Use, cp["assetType"])
		}
		ap, hasAP := cp["algorithmProperties"].(map[string]any)
		if hasAP != (f.Algorithm != "" && f.Use != "protocol") {
			t.Errorf("%s algorithmProperties presence = %v", f.Use, hasAP)
		}
		pp, hasPP := cp["protocolProperties"].(map[string]any)
		if hasPP != (f.Use == "protocol") {
			t.Errorf("%s protocolProperties presence = %v", f.Use, hasPP)
		}
		if f.Use == "protocol" && (pp["type"] != "tls" || pp["version"] != strings.TrimPrefix(f.Algorithm, "TLS")) {
			t.Errorf("%s protocolProperties = %v", f.Algorithm, pp)
		}
		if f.Use == "signature" && ap["primitive"] != "signature" {
			t.Errorf("RSA signature primitive = %v", ap["primitive"])
		}
		if f.Use == "encryption" && (ap["primitive"] != "pke" || ap["parameterSetIdentifier"] != "2048") {
			t.Errorf("RSA encryption ap = %v", ap)
		}
		if f.Use == "key-exchange" && (ap["curve"] != "P-256" || c["name"] != "ECDH-P-256") {
			t.Errorf("ECDH ap = %v name %v", ap, c["name"])
		}
		if f.Use == "certificate" {
			cert := cp["certificateProperties"].(map[string]any)
			if cert["subjectName"] != "CN=a" || cert["issuerName"] != "CN=b" || cert["notValidAfter"] != "2030-01-01T00:00:00Z" {
				t.Errorf("cert = %v", cert)
			}
		} else if _, ok := cp["certificateProperties"]; ok {
			t.Errorf("%s has certificateProperties", f.Use)
		}
		occ := c["evidence"].(map[string]any)["occurrences"].([]any)[0].(map[string]any)
		if occ["location"] != f.Path || (f.Line != 0 && int(occ["line"].(float64)) != f.Line) {
			t.Errorf("occurrence = %v", occ)
		}
	}
}

func TestRoundTripEdges(t *testing.T) {
	s := sampleScan()
	s.Findings = []finding.Finding{{ID: "x", Surface: "live", Path: "h:443", Algorithm: "RSA", Use: "certificate", Control: "ca"}}
	s.Scope = []string{}
	s.Coverage = finding.Coverage{Skipped: []finding.Skip{}, TargetsOK: []string{}}
	for _, sc := range []finding.Scan{s, func() finding.Scan { e := s; e.Findings = nil; return e }()} {
		b, err := Marshal(sc)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unmarshal(b)
		if err != nil {
			t.Fatal(err)
		}
		got.StartedAt, got.FinishedAt = sc.StartedAt, sc.FinishedAt
		if !reflect.DeepEqual(got, sc) {
			t.Errorf("mismatch\n got %+v\nwant %+v", got, sc)
		}
	}
}

func TestUnmarshalTolerance(t *testing.T) {
	b, _ := Marshal(sampleScan())
	var m map[string]any
	json.Unmarshal(b, &m)
	md := m["metadata"].(map[string]any)
	md["properties"] = append(md["properties"].([]any), map[string]any{"name": "other:thing", "value": "1"})
	md["extra"] = "x"
	c := m["components"].([]any)[0].(map[string]any)
	c["properties"] = append(c["properties"].([]any), map[string]any{"name": "vendor:y", "value": "2"})
	c["unknownField"] = 1
	b2, _ := json.Marshal(m)
	got, err := Unmarshal(b2)
	if err != nil || len(got.Findings) != 8 || got.Findings[0].Attrs["vendor:y"] != "" {
		t.Errorf("err=%v findings=%d", err, len(got.Findings))
	}
	for _, bad := range []string{`{"bomFormat":"SPDX"}`, `not json`, ``, `{"bomFormat":"CycloneDX","metadata":{"timestamp":"yesterday"}}`} {
		if _, err := Unmarshal([]byte(bad)); err == nil {
			t.Errorf("Unmarshal(%q) succeeded", bad)
		}
	}
}
