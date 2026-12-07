package main

import (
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
	for _, c := range []string{"scan", "report", "rules"} {
		_, errs, code := goRun(t, c)
		if code != 1 || !strings.Contains(errs, "not implemented") {
			t.Errorf("%s: code=%d stderr=%q", c, code, errs)
		}
	}
}
