package main

import (
	"os"
	"path/filepath"
	"testing"

	"rsascan/internal/outfile"
)

// TestOutputsArePrivate: the CBOM and report list key locations,
// fingerprints, hosts and paths, so they and the folder rsa-scan creates for
// them are readable by the owner only (mode bits on POSIX, an owner-only
// access list on Windows), including when --force replaces an existing,
// wider-mode file.
func TestOutputsArePrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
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
	for _, p := range []string{dir, cbomPath, forced, html} {
		ok, err := outfile.Private(p)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("%s: readable by others: %s", filepath.Base(p), outfile.Describe(p))
		}
	}
}

// TestOutputsNeverFollowSymlinks: a scanned repository that plants
// report.html or inventory.cbom.json as a symlink cannot make report or
// scan --force write to, truncate or chmod the link's target.
func TestOutputsNeverFollowSymlinks(t *testing.T) {
	dir := t.TempDir()
	cbomPath := filepath.Join(dir, "inventory.cbom.json")
	if _, errs, code := goRun(t, "scan", "--code", "testdata/repo", "-o", cbomPath); code != 0 {
		t.Fatalf("scan: code=%d stderr=%q", code, errs)
	}
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(sentinel)
	link := filepath.Join(dir, "report.html")
	if err := os.Symlink(sentinel, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, _, code := goRun(t, "report", cbomPath); code == 0 {
		t.Error("report wrote through a symlinked report.html")
	}
	forced := filepath.Join(dir, "forced.cbom.json")
	if err := os.Symlink(sentinel, forced); err != nil {
		t.Fatal(err)
	}
	if _, _, code := goRun(t, "scan", "--code", "testdata/repo", "--force", "-o", forced); code == 0 {
		t.Error("scan --force wrote through a symlink")
	}
	b, _ := os.ReadFile(sentinel)
	fi, _ := os.Stat(sentinel)
	if string(b) != "keep" || fi.Mode() != before.Mode() {
		t.Fatalf("sentinel changed: %q %v", b, fi.Mode().Perm())
	}
}
