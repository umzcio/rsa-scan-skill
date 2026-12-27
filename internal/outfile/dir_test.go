package outfile

import (
	"os"
	"path/filepath"
	"testing"
)

// TestDirReportsExistingFolder: Dir reports true when the folder already
// existed and false when it created it, so callers can refuse to reuse a
// folder a scanned tree planted.
func TestDirReportsExistingFolder(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)

	fresh := filepath.Join("out", "2026-12-17")
	existed, err := Dir(fresh)
	if err != nil || existed {
		t.Fatalf("fresh folder: existed=%v err=%v", existed, err)
	}

	existing := filepath.Join("out", "2026-12-18")
	if err := os.MkdirAll(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	existed, err = Dir(existing)
	if err != nil || !existed {
		t.Fatalf("existing folder: existed=%v err=%v", existed, err)
	}
}

// Every missing parent Dir creates is private, not only the last one.
func TestDirCreatesPrivateParents(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "a", "b", "c")
	if existed, err := Dir(dir); err != nil || existed {
		t.Fatalf("Dir: existed %v, err %v", existed, err)
	}
	for _, p := range []string{filepath.Join(base, "a"), filepath.Join(base, "a", "b"), dir} {
		if ok, err := Private(p); err != nil || !ok {
			t.Errorf("%s private=%v err=%v (%s)", p, ok, err, Describe(p))
		}
	}
	if err := Write(filepath.Join(dir, "x.json"), []byte("{}"), false); err != nil {
		t.Fatal(err)
	}
	if err := Write(filepath.Join(dir, "x.json"), []byte("{ }"), true); err != nil {
		t.Fatal(err)
	}
	if ok, err := Private(filepath.Join(dir, "x.json")); err != nil || !ok {
		t.Errorf("file private=%v err=%v", ok, err)
	}
}

// A file where the output folder should be is refused.
func TestDirRefusesFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Dir(p); err == nil {
		t.Error("a regular file was accepted as the output folder")
	}
}
