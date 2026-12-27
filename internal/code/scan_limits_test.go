package code

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
)

// A file of one short match repeated to the size limit yields a bounded
// number of findings, keeps a different finding at its end, and is named in
// coverage.
func TestScanLimitsRepeatedMatches(t *testing.T) {
	dir := t.TempDir()
	body := strings.Repeat("rsa.GenerateKey(r, 2048)\n", 60_000) + "ecdsa.GenerateKey(elliptic.P256(), r)\n"
	if err := os.WriteFile(filepath.Join(dir, "big.go"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	fds, cov := Scan(dir, Options{})
	if len(fds) != maxKindFindings+1 {
		t.Fatalf("%d findings, want %d", len(fds), maxKindFindings+1)
	}
	if last := fds[len(fds)-1]; last.Algorithm != "ECDSA" || last.Line != 60_001 {
		t.Errorf("the different finding at the end is missing: %+v", last)
	}
	var limit []finding.Skip
	for _, sk := range cov.Skipped {
		if sk.Reason == "match-limit" {
			limit = append(limit, sk)
		}
	}
	if len(limit) != 1 || limit[0].Path != "big.go" || !strings.HasPrefix(limit[0].Detail, "59900 ") {
		t.Errorf("coverage: %+v", limit)
	}
}

// A detector that never returns costs one file, recorded as a timeout; the
// rest of the scan completes.
func TestScanFileTimeout(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{"a_stuck.go": "package x\n", "b_ok.go": "package x\nvar _ = rsa.GenerateKey\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldDetect, oldTimeout := detectAll, fileTimeout
	t.Cleanup(func() { detectAll, fileTimeout = oldDetect, oldTimeout })
	fileTimeout = 50 * time.Millisecond
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	detectAll = func(f File) ([]finding.Finding, []finding.Skip) {
		if f.Rel == "a_stuck.go" {
			<-block
		}
		return oldDetect(f)
	}
	fds, cov := Scan(dir, Options{})
	if len(fds) != 1 || fds[0].Path != "b_ok.go" {
		t.Errorf("findings: %+v", fds)
	}
	found := false
	for _, sk := range cov.Skipped {
		found = found || (sk.Path == "a_stuck.go" && sk.Reason == "timeout")
	}
	if !found {
		t.Errorf("no timeout skip: %+v", cov.Skipped)
	}
}
