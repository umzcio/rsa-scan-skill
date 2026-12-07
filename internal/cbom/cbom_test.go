package cbom

import (
	"encoding/json"
	"reflect"
	"regexp"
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
