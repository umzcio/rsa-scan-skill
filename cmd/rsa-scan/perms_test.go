package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestOutputsArePrivate: the CBOM and report list key locations,
// fingerprints, hosts and paths, so they are written readable by the owner
// only, including when --force replaces an existing, wider-mode file.
func TestOutputsArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions")
	}
	dir := t.TempDir()
	cbomPath := filepath.Join(dir, "inventory.cbom.json")
	if _, errs, code := goRun(t, "scan", "--code", "testdata/repo", "-o", cbomPath); code != 0 {
		t.Fatalf("scan: code=%d stderr=%q", code, errs)
	}
	forced := filepath.Join(dir, "forced.cbom.json")
	if err := os.WriteFile(forced, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errs, code := goRun(t, "scan", "--code", "testdata/repo", "--force", "-o", forced); code != 0 {
		t.Fatalf("scan --force: code=%d stderr=%q", code, errs)
	}
	html := filepath.Join(dir, "report.html")
	if _, errs, code := goRun(t, "report", cbomPath, "-o", html); code != 0 {
		t.Fatalf("report: code=%d stderr=%q", code, errs)
	}
	for _, p := range []string{cbomPath, forced, html} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if m := st.Mode().Perm(); m != 0o600 {
			t.Errorf("%s: mode %v, want 0600", filepath.Base(p), m)
		}
	}
}
