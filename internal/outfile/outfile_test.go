package outfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mustPrivate(t *testing.T, path string) {
	t.Helper()
	ok, err := Private(path)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Errorf("%s: readable by others: %s", path, Describe(path))
	}
}

func TestWriteIsPrivate(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := Dir(filepath.Join("rsa-scan-output", "2026-12-07")); err != nil {
		t.Fatal(err)
	}
	mustPrivate(t, filepath.Join("rsa-scan-output", "2026-12-07"))
	p := filepath.Join("rsa-scan-output", "2026-12-07", "inventory.cbom.json")
	if err := Write(p, []byte("one"), false); err != nil {
		t.Fatal(err)
	}
	mustPrivate(t, p)
	if err := Write(p, []byte("two"), false); !errors.Is(err, ErrExist) {
		t.Fatalf("second create: %v, want ErrExist", err)
	}
	if err := os.WriteFile("wide.html", []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Write("wide.html", []byte("new"), true); err != nil {
		t.Fatal(err)
	}
	mustPrivate(t, "wide.html")
	if b, _ := os.ReadFile("wide.html"); string(b) != "new" {
		t.Fatalf("content %q", b)
	}
	left, _ := filepath.Glob(".rsa-scan-*.tmp")
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// symlinkOrSkip makes a symlink, skipping where that needs a privilege the
// test lacks (Windows without developer mode).
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

func TestWriteNeverFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	sentinel := filepath.Join(dir, "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(sentinel)
	symlinkOrSkip(t, sentinel, "report.html")
	symlinkOrSkip(t, filepath.Join(dir, "created-by-link"), "dangling.html")
	for _, overwrite := range []bool{false, true} {
		for _, p := range []string{"report.html", "dangling.html"} {
			if err := Write(p, []byte("x"), overwrite); err == nil {
				t.Errorf("Write(%s, overwrite=%v) followed a symlink", p, overwrite)
			}
		}
	}
	if b, _ := os.ReadFile(sentinel); string(b) != "keep" {
		t.Fatalf("sentinel changed: %q", b)
	}
	if fi, _ := os.Stat(sentinel); fi.Mode() != before.Mode() {
		t.Fatalf("sentinel mode changed: %v", fi.Mode())
	}
	if _, err := os.Lstat(filepath.Join(dir, "created-by-link")); err == nil {
		t.Fatal("dangling link's target was created")
	}
}

func TestDirRefusesSymlinkedFolder(t *testing.T) {
	dir := t.TempDir()
	elsewhere := t.TempDir()
	t.Chdir(dir)
	symlinkOrSkip(t, elsewhere, "rsa-scan-output")
	if _, err := Dir(filepath.Join("rsa-scan-output", "2026-12-07")); err == nil {
		t.Fatal("Dir followed a symlinked rsa-scan-output")
	}
	if err := Write(filepath.Join("rsa-scan-output", "report.html"), []byte("x"), true); err == nil {
		t.Fatal("Write followed a symlinked folder")
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Fatalf("files created through the link: %v", ents)
	}
}
