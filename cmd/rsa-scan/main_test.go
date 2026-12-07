package main

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// goRun builds the binary and runs it; `go run` collapses child exit codes to 1.
func goRun(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "rsa-scan")
	if b, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	cmd := exec.Command(bin, args...)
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

func TestStubSubcommands(t *testing.T) {
	for _, c := range []string{"scan", "report"} {
		_, errs, code := goRun(t, c)
		if code != 1 || !strings.Contains(errs, "not implemented") {
			t.Errorf("%s: code=%d stderr=%q", c, code, errs)
		}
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
