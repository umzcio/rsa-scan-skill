package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rsascan/internal/cbom"
	"rsascan/internal/finding"
)

// writeCBOM writes a two-finding CBOM recorded under profile and returns its
// path and the findings' IDs.
func writeCBOM(t *testing.T, dir, profile string) (string, []string) {
	t.Helper()
	fs := []finding.Finding{
		{Surface: "code", Path: "src/a.py", Line: 3, Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you", Detector: "code.python.rsa-generate", Evidence: "rsa.generate_private_key"},
		{Surface: "live", Path: "a.example:443", Algorithm: "ECDH", Curve: "X25519", Use: "key-exchange", Control: "you", Detector: "live.tls.kex", Evidence: "X25519"},
	}
	finding.AssignIDs(fs)
	s := finding.Scan{ScannerVersion: "test", RulesVersion: "1", Profile: profile, Host: "h", OS: "linux", Arch: "amd64",
		StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC(), Scope: []string{"code:/x"}, Findings: fs,
		Coverage: finding.Coverage{FilesRead: 2, Skipped: []finding.Skip{}, TargetsOK: []string{}}}
	b, err := cbom.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "x.cbom.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p, []string{fs[0].ID, fs[1].ID}
}

func TestReportCmd(t *testing.T) {
	dir := t.TempDir()
	in, _ := writeCBOM(t, dir, "general")
	out := filepath.Join(dir, "r.html")
	_, errs, code := goRun(t, "report", in, "--profile", "cnsa2", "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"profile":"cnsa2"`) || !strings.Contains(errs, out) {
		t.Errorf("profile not applied or path not printed; stderr=%q", errs)
	}
}

func TestReportCmdDefaults(t *testing.T) {
	dir := t.TempDir()
	in, _ := writeCBOM(t, dir, "cnsa2")
	_, errs, code := goRun(t, "report", in)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, err := os.ReadFile(filepath.Join(dir, "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"profile":"cnsa2"`) {
		t.Error("profile did not default to the CBOM's recorded profile")
	}
}

func TestReportCmdReviewAndBaseline(t *testing.T) {
	dir := t.TempDir()
	in, ids := writeCBOM(t, dir, "general")
	rev := filepath.Join(dir, "review.json")
	os.WriteFile(rev, []byte(`{"version":1,"findings":{"`+ids[0]+`":{"status":"confirmed","note":"release signing"}}}`), 0o644)
	out := filepath.Join(dir, "r.html")
	_, errs, code := goRun(t, "report", "--review", rev, "--baseline", in, in, "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "release signing") || !strings.Contains(string(b), `"hasBaseline":true`) {
		t.Error("review or baseline not applied")
	}
}

func TestReportCmdUnknownReviewID(t *testing.T) {
	dir := t.TempDir()
	in, _ := writeCBOM(t, dir, "general")
	rev := filepath.Join(dir, "review.json")
	os.WriteFile(rev, []byte(`{"version":1,"findings":{"deadbeefdeadbeef":{"status":"confirmed"}}}`), 0o644)
	out := filepath.Join(dir, "r.html")
	_, errs, code := goRun(t, "report", in, "--review", rev, "-o", out)
	if code != 1 || !strings.Contains(errs, "deadbeefdeadbeef") {
		t.Errorf("code=%d stderr=%q", code, errs)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("report written despite review error")
	}
}

func TestReportCmdErrors(t *testing.T) {
	dir := t.TempDir()
	in, _ := writeCBOM(t, dir, "general")
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"bomFormat":"nope"}`), 0o644)
	cases := []struct {
		name string
		args []string
		code int
	}{
		{"no cbom", []string{"report"}, 2},
		{"two cboms", []string{"report", in, in}, 2},
		{"bad flag", []string{"report", in, "--bogus"}, 2},
		{"bad profile", []string{"report", in, "--profile", "nope"}, 2},
		{"missing cbom", []string{"report", filepath.Join(dir, "missing.json")}, 1},
		{"invalid cbom", []string{"report", bad}, 1},
		{"missing review", []string{"report", in, "--review", filepath.Join(dir, "none.json")}, 1},
		{"invalid baseline", []string{"report", in, "--baseline", bad}, 1},
	}
	for _, c := range cases {
		_, errs, code := goRun(t, c.args...)
		if code != c.code {
			t.Errorf("%s: code=%d want %d stderr=%q", c.name, code, c.code, errs)
		}
	}
}

func TestReportCmdSummaryPlurals(t *testing.T) {
	dir := t.TempDir()
	in, ids := writeCBOM(t, dir, "general")
	rev := filepath.Join(dir, "review.json")
	os.WriteFile(rev, []byte(`{"version":1,"findings":{"`+ids[0]+`":{"status":"false-positive","reason":"fixture"}}}`), 0o644)
	_, errs, code := goRun(t, "report", in, "--review", rev, "-o", filepath.Join(dir, "r.html"))
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	if !strings.Contains(errs, "1 finding (0 vendor-controlled) · 1 false positive · ") {
		t.Errorf("summary not singular: %q", errs)
	}
	_, errs, _ = goRun(t, "report", in, "-o", filepath.Join(dir, "r2.html"))
	if !strings.Contains(errs, "2 findings (0 vendor-controlled) · 0 false positives · ") {
		t.Errorf("summary not plural: %q", errs)
	}
}
