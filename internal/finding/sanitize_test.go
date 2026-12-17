package finding

import (
	"strings"
	"testing"
)

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func badScan() Scan {
	return Scan{
		Findings: []Finding{
			{
				ID: "x", Surface: "code",
				Path:      "a\x1b[31mFAKE ROW\nb.pem",
				Line:      1,
				Algorithm: "RSA",
				Curve:     "\x1b]0;title\x07P-256" + strings.Repeat("c", 200),
				Use:       "signature",
				Control:   "you",
				Detector:  "code.test",
				Evidence:  "k = \x1b[2J2028\u2029",
				Attrs:     map[string]string{"hostKey": "/etc/ssh\x1b]0;p\x07", "setting": "x\u202e\r\ny"},
			},
			{
				ID: "clean", Surface: "code", Path: "src/clean.py", Algorithm: "RSA",
				Use: "signature", Control: "you", Detector: "code.test", Evidence: "rsa.generate(2048)",
			},
		},
		Coverage: Coverage{
			Skipped: []Skip{
				{Path: "dir\u2028\u2029/f\x0bile", Reason: "binary", Detail: "err: \x1b[31mred\x1b[0m"},
			},
		},
	}
}

func checkClean(t *testing.T, s Scan) {
	t.Helper()
	// needsEscape is the package's own one-line test: anything it flags must
	// not survive sanitization raw.
	for _, f := range s.Findings {
		for name, v := range map[string]string{"path": f.Path, "curve": f.Curve, "evidence": f.Evidence} {
			if strings.ContainsFunc(v, needsEscape) {
				t.Errorf("finding %s field %s holds a control: %q", f.ID, name, v)
			}
		}
		for k, v := range f.Attrs {
			if strings.ContainsFunc(v, needsEscape) {
				t.Errorf("finding %s attr %s holds a control: %q", f.ID, k, v)
			}
		}
	}
	for _, sk := range s.Coverage.Skipped {
		for name, v := range map[string]string{"path": sk.Path, "detail": sk.Detail} {
			if strings.ContainsFunc(v, needsEscape) {
				t.Errorf("skip %s field %s holds a control: %q", sk.Reason, name, v)
			}
		}
	}
}

func TestSanitizeScanNeutralizesControls(t *testing.T) {
	s := badScan()
	SanitizeScan(&s)
	checkClean(t, s)
	if f := s.Findings[0]; !strings.Contains(f.Path, `\x1b[31m`) || !strings.Contains(f.Path, `\x0a`) ||
		!strings.Contains(f.Evidence, `\u2029`) {
		t.Errorf("escapes missing: path=%q evidence=%q", f.Path, f.Evidence)
	}
	// The curve value is escaped and capped to maxCurveRunes runes.
	if f := s.Findings[0]; len([]rune(f.Curve)) > maxCurveRunes {
		t.Errorf("curve %d runes, cap %d", len([]rune(f.Curve)), maxCurveRunes)
	}
	// Skipped path and detail are one line each, controls escaped.
	sk := s.Coverage.Skipped[0]
	if strings.ContainsAny(sk.Path, "\n\x0b") || strings.Contains(sk.Detail, "\x1b") {
		t.Errorf("skip not sanitized: %q / %q", sk.Path, sk.Detail)
	}
	if !strings.Contains(sk.Detail, `\x1b[31m`) {
		t.Errorf("detail escapes missing: %q", sk.Detail)
	}
}

func TestSanitizeScanIdempotent(t *testing.T) {
	s := badScan()
	SanitizeScan(&s)
	first := s.Findings[0]
	firstAttrs := append([]string(nil), keysOf(first.Attrs)...)
	SanitizeScan(&s)
	second := s.Findings[0]
	if second.Path != first.Path || second.Evidence != first.Evidence || second.Curve != first.Curve {
		t.Errorf("not idempotent: %+v vs %+v", second, first)
	}
	if len(second.Attrs) != len(first.Attrs) {
		t.Fatalf("attrs changed: %v vs %v", second.Attrs, first.Attrs)
	}
	for _, k := range firstAttrs {
		if second.Attrs[k] != first.Attrs[k] {
			t.Errorf("attr %s not idempotent: %q vs %q", k, second.Attrs[k], first.Attrs[k])
		}
	}
}

func TestSanitizeScanKeepsCleanTextAndIDs(t *testing.T) {
	s := Scan{
		Findings: []Finding{{
			Surface: "code", Path: "src/app.py", Line: 3, Algorithm: "RSA", KeySize: 2048,
			Use: "signature", Control: "you", Detector: "code.python.rsa-generate",
			Evidence: "Grüße, 日本 ✓ rsa.generate_private_key(65537, 2048)",
			Attrs:    map[string]string{"setting": "X25519MLKEM768:X25519"},
		}},
	}
	before := s.Findings[0]
	AssignIDs(s.Findings)
	wantID := s.Findings[0].ID
	// Rebuild the finding with its ID and sanitize: a clean scan changes
	// nothing, so IDs computed before a sanitize round keep their value.
	s2 := Scan{Findings: []Finding{before}}
	AssignIDs(s2.Findings)
	SanitizeScan(&s2)
	if s2.Findings[0].ID != wantID {
		t.Errorf("ID changed under sanitization: %s vs %s", s2.Findings[0].ID, wantID)
	}
	if s2.Findings[0].Evidence != before.Evidence || s2.Findings[0].Path != before.Path ||
		s2.Findings[0].Attrs["setting"] != before.Attrs["setting"] {
		t.Errorf("clean text changed: %+v", s2.Findings[0])
	}
}
