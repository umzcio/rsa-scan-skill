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
