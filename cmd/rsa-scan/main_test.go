package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"rsascan/internal/cbom"
)

var testBin string

// TestMain builds the binary once; `go run` collapses child exit codes to 1.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "rsa-scan-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	name := "rsa-scan"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	testBin = filepath.Join(dir, name)
	if b, err := exec.Command("go", "build", "-o", testBin, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n%s", err, b)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func goRun(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(testBin, args...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

func TestVersionSubcommand(t *testing.T) {
	out, _, code := goRun(t, "version")
	if code != 0 || !strings.Contains(out, "rsa-scan dev") {
		t.Fatalf("code=%d stdout=%q", code, out)
	}
}

func TestUnknownSubcommand(t *testing.T) {
	_, errs, code := goRun(t, "bogus")
	if code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestReportStub(t *testing.T) {
	_, errs, code := goRun(t, "report")
	if code != 1 || !strings.Contains(errs, "not implemented") {
		t.Errorf("code=%d stderr=%q", code, errs)
	}
}

func TestScanCmdCode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "-o", out)
	if code != 0 || !strings.Contains(errs, "findings") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s, err := cbom.Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Findings) < 1 || s.Profile != "general" || len(s.Scope) != 1 || !strings.HasPrefix(s.Scope[0], "code:") {
		t.Errorf("scan = %+v", s)
	}
	if _, ok := s.Findings[0].Attrs["root"]; ok {
		t.Errorf("single root should not set Attrs[root]")
	}
}

func TestScanCmdMultipleRoots(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "--code", "testdata/repo", "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, _ := os.ReadFile(out)
	s, err := cbom.Unmarshal(b)
	if err != nil || len(s.Scope) != 2 || len(s.Findings) < 2 {
		t.Fatalf("err=%v scan=%+v", err, s)
	}
	ids := map[string]bool{}
	for _, f := range s.Findings {
		if f.Attrs["root"] == "" || ids[f.ID] {
			t.Errorf("bad finding %+v", f)
		}
		ids[f.ID] = true
	}
}

func TestScanCmdRequiresSurface(t *testing.T) {
	_, errs, code := goRun(t, "scan")
	if code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestRulesSubcommand(t *testing.T) {
	out, errs, code := goRun(t, "rules", "--profile", "cnsa2")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	for _, want := range []string{
		"2026.12.1", "profile: cnsa2",
		"NIST IR 8547", "2026-10-27",
		"Immediate Actions to Push Toward Post-Quantum (PP-26-4956)", "2026-12-02",
		"web", "2033", "procurement note", "2027-01-01",
		"X25519MLKEM768", "SecP384r1MLKEM1024",
		"CNSA 1.0 interim if curve==P-384|P-521", "CNSA 1.0 interim if keySize>=3072",
		"LMS", "XMSS",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "broken") {
		t.Errorf("stdout says broken:\n%s", out)
	}

	out, _, code = goRun(t, "rules")
	if code != 0 || !strings.Contains(out, "profile: general") || strings.Contains(out, "procurement note") {
		t.Errorf("default profile: code=%d stdout=%q", code, out)
	}
}

func TestRulesSubcommandJSON(t *testing.T) {
	out, errs, code := goRun(t, "rules", "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	var v struct {
		Version    string
		Profile    string
		Sources    []struct{ ID, Title, Date string }
		Algorithms []struct {
			Name    string
			FailsBy []int
			Sources []struct{ Title, Date string }
		}
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if v.Version != "2026.12.1" || v.Profile != "general" || len(v.Sources) != 4 || len(v.Algorithms) == 0 {
		t.Errorf("got %+v", v)
	}
	if len(v.Algorithms[0].Sources) == 0 || v.Algorithms[0].Sources[0].Date == "" {
		t.Errorf("algorithm sources lack titles/dates: %+v", v.Algorithms[0])
	}
}

func TestRulesSubcommandBadProfile(t *testing.T) {
	_, errs, code := goRun(t, "rules", "--profile", "fips")
	if code != 2 || !strings.Contains(errs, "fips") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestScanCmdDefaultOutputPath(t *testing.T) {
	dir := t.TempDir()
	src, _ := filepath.Abs("testdata/repo")
	cmd := exec.Command(testBin, "scan", "--code", src)
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "rsa-scan-output", "????-??-??", "inventory.cbom.json"))
	if len(matches) != 1 {
		t.Fatalf("default output not found, got %v", matches)
	}
}

func TestScanCmdBadArgs(t *testing.T) {
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "--profile", "fips")
	if code != 2 || !strings.Contains(errs, "fips") {
		t.Errorf("bad profile: code=%d stderr=%q", code, errs)
	}
	_, errs, code = goRun(t, "scan", "--code", "testdata/does-not-exist", "-o", filepath.Join(t.TempDir(), "x.json"))
	if code != 1 || !strings.Contains(errs, "does-not-exist") {
		t.Errorf("missing path: code=%d stderr=%q", code, errs)
	}
	_, errs, code = goRun(t, "scan", "--code", "testdata/repo", "extra")
	if code != 2 || !strings.Contains(errs, "usage") {
		t.Errorf("positional: code=%d stderr=%q", code, errs)
	}
}
