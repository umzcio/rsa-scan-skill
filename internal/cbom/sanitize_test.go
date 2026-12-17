package cbom

import (
	"strings"
	"testing"
	"unicode"

	"rsascan/internal/finding"
)

// hasCtl reports whether s holds anything finding.Sanitize escapes, from
// outside the package.
func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f ||
			r == ' ' || r == ' ' || unicode.Is(unicode.Cf, r)
	})
}

// TestMarshalSanitizesHostileFields: a scan holding control bytes in every
// attacker-controlled field marshals to a document whose decoded values are
// one line of visible text each, and the round trip is lossless afterwards
// (marshal, unmarshal, marshal again yields the same document).
func TestMarshalSanitizesHostileFields(t *testing.T) {
	s := finding.Scan{
		ScannerVersion: "test", RulesVersion: "test", Profile: "general",
		Findings: []finding.Finding{{
			Surface: "code", Path: "a\x1b[31mFAKE ROW\nb.pem", Algorithm: "RSA",
			Use: "signature", Control: "you", Detector: "code.test",
			Evidence: "rsa\x00gen", Curve: "\x1b]0;t\x07secp256k1",
			Attrs: map[string]string{"hostKey": "/etc/\x1b]0;p\x07host", "root": "/x\u202e/y"},
		}},
		Coverage: finding.Coverage{
			FilesRead: 1,
			Skipped:   []finding.Skip{{Path: "d\u2028ir/f\x0bile", Reason: "binary", Detail: "err\x1b[31m"}},
		},
	}
	b, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	f := got.Findings[0]
	for name, v := range map[string]string{"path": f.Path, "curve": f.Curve, "evidence": f.Evidence} {
		if hasCtl(v) {
			t.Errorf("decoded finding %s holds a control: %q", name, v)
		}
	}
	for k, v := range f.Attrs {
		if hasCtl(v) {
			t.Errorf("decoded attr %s holds a control: %q", k, v)
		}
	}
	sk := got.Coverage.Skipped[0]
	if hasCtl(sk.Path) || hasCtl(sk.Detail) {
		t.Errorf("decoded skip holds a control: %q / %q", sk.Path, sk.Detail)
	}
	if !strings.Contains(f.Path, `\x1b[31m`) || !strings.Contains(f.Path, `\x0a`) {
		t.Errorf("escapes missing in path: %q", f.Path)
	}
	// Sanitization is idempotent: the re-marshaled document is identical
	// (the random serialNumber UUID is the one field that must differ).
	b2, err := Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if withoutSerial(string(b)) != withoutSerial(string(b2)) {
		t.Error("round trip is not stable under re-marshal")
	}
}

// withoutSerial removes the random serialNumber line so two marshals of the
// same scan compare equal.
func withoutSerial(s string) string {
	lines := strings.Split(s, "\n")
	out := lines[:0]
	for _, l := range lines {
		if !strings.Contains(l, `"serialNumber"`) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
