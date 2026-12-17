package code

import (
	"os"
	"strings"
	"testing"

	"rsascan/internal/finding"
)

// osWriteFile keeps the file-writing helper name short in tests.
func osWriteFile(name string, data []byte) error {
	return os.WriteFile(name, data, 0o600)
}

// TestDetectLongLineMultiLineMatch: a line over the long-line evidence
// threshold whose detector match continues onto the next line (a \s* over a
// newline) must produce a finding, not an out-of-range panic (the match end
// is clamped to the line before any slicing).
func TestDetectLongLineMultiLineMatch(t *testing.T) {
	// generateKeyPair(?:Sync)?\(\s*['"]rsa... : the \s* runs over the newline,
	// so the match ends on line 2 while the hit is reported on line 1.
	pad := strings.Repeat("x", 600)
	src := pad + `crypto.generateKeyPairSync(` + "\n" + `'rsa', { modulusLength: 2048 });` + "\n"
	got := DetectSource(File{Rel: "app.js", Data: []byte(src), Kind: "source:javascript"})
	if len(got) != 1 {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
	f := got[0]
	if f.Detector != "code.javascript.rsa-keypair" || f.Line != 1 || f.KeySize != 2048 {
		t.Fatalf("%+v", f)
	}
	for _, r := range f.Evidence {
		if r == '\n' || r == '\r' {
			t.Fatalf("evidence holds a raw line break: %q", f.Evidence)
		}
	}
}

// TestContainDetectorPanic: a panic while analysing one file becomes one
// coverage skip for that file, with a one-line, attacker-safe detail, and
// other files are unaffected (Scan calls detectFile for every file).
func TestContainDetectorPanic(t *testing.T) {
	f := File{Rel: "boom\x1b[31m.js", Data: []byte("x"), Kind: "source:javascript"}
	fds, skips := containPanics(f, func() ([]finding.Finding, []finding.Skip) {
		panic("runtime error: index out of range [999] with length 5\x1b[2J")
	})
	if len(fds) != 0 || len(skips) != 1 {
		t.Fatalf("fds=%d skips=%d", len(fds), len(skips))
	}
	s := skips[0]
	if s.Path != `boom\x1b[31m.js` || s.Reason != "unreadable" {
		t.Fatalf("%+v", s)
	}
	if !strings.HasPrefix(s.Detail, "detector failed: runtime error") || strings.ContainsAny(s.Detail, "\x1b\n\r") {
		t.Fatalf("detail %q", s.Detail)
	}
	if len(s.Detail) > 220 {
		t.Fatalf("detail unbounded: %d bytes", len(s.Detail))
	}
}

// TestScanDetectsAcrossFiles: the scan path itself still finds findings in
// every file and reports them with coverage.
func TestScanDetectsAcrossFiles(t *testing.T) {
	dir := t.TempDir()
	if err := osWriteFile(dir+"/a.py", []byte("import rsa\nrsa.generate_private_key(65537, 2048)\n")); err != nil {
		t.Fatal(err)
	}
	fds, cov := Scan(dir, Options{})
	if len(fds) != 1 || fds[0].Detector != "code.python.rsa-generate" || cov.FilesRead != 1 {
		t.Fatalf("fds=%+v cov=%+v", fds, cov)
	}
}
