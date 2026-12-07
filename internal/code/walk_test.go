package code

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
)

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func collect(root string, opt Options) (map[string]File, []string, finding.Coverage) {
	files := map[string]File{}
	var order []string
	cov := Walk(root, opt, func(f File) {
		files[f.Rel] = f
		order = append(order, f.Rel)
	})
	return files, order, cov
}

func skipFor(cov finding.Coverage, path string) (finding.Skip, bool) {
	for _, s := range cov.Skipped {
		if s.Path == path {
			return s, true
		}
	}
	return finding.Skip{}, false
}

func TestWalkVisitsClaimed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "app.py", []byte("print(1)\n"))
	write(t, root, "go.mod", []byte("module x\n"))
	write(t, root, "id.pem", []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	write(t, root, "package.json", []byte("{}"))
	write(t, root, "conf/nginx.conf", []byte("server {}"))
	write(t, root, "main.tf", []byte(""))
	write(t, root, "a.env.example", []byte("K=v"))
	write(t, root, "notes.txt", []byte("hi"))
	write(t, root, "sneaky.yaml", []byte("key: |\n  -----BEGIN RSA PRIVATE KEY-----\n"))
	write(t, root, "cert.p12", []byte{0x30, 0x00, 0x82})
	write(t, root, "ui.tsx", []byte("x"))
	write(t, root, "requirements-dev.txt", []byte("x"))
	files, _, cov := collect(root, Options{})
	want := map[string]FileKind{
		"app.py":               "source:python",
		"go.mod":               "manifest:go",
		"id.pem":               "keymaterial",
		"package.json":         "manifest:npm",
		"conf/nginx.conf":      "config:nginx.conf",
		"main.tf":              "config:tf",
		"a.env.example":        "config:env",
		"sneaky.yaml":          "config:yaml",
		"cert.p12":             "keymaterial",
		"ui.tsx":               "source:typescript",
		"requirements-dev.txt": "manifest:python",
	}
	for rel, kind := range want {
		f, ok := files[rel]
		if !ok {
			t.Errorf("%s not visited", rel)
			continue
		}
		if f.Kind != kind {
			t.Errorf("%s kind = %q, want %q", rel, f.Kind, kind)
		}
		if f.Abs != filepath.Join(root, filepath.FromSlash(rel)) {
			t.Errorf("%s abs = %q", rel, f.Abs)
		}
	}
	if _, ok := files["notes.txt"]; ok {
		t.Error("notes.txt should not be visited")
	}
	if s, ok := skipFor(cov, "notes.txt"); !ok || s.Reason != "type-not-claimed" {
		t.Errorf("notes.txt skip = %+v, %v", s, ok)
	}
	if cov.FilesRead != len(want) {
		t.Errorf("FilesRead = %d, want %d", cov.FilesRead, len(want))
	}
	if !bytes.Contains(files["app.py"].Data, []byte("print")) {
		t.Error("Data not populated")
	}
}

func TestWalkSingleFileRoot(t *testing.T) {
	root := t.TempDir()
	write(t, root, "x/app.go", []byte("package x"))
	files, _, cov := collect(filepath.Join(root, "x", "app.go"), Options{})
	if f, ok := files["app.go"]; !ok || f.Kind != "source:go" || cov.FilesRead != 1 {
		t.Fatalf("files=%v cov=%+v", files, cov)
	}
}

func TestWalkExcludesVendored(t *testing.T) {
	root := t.TempDir()
	write(t, root, "node_modules/lib/index.js", []byte("x"))
	write(t, root, "node_modules/lib/sub/b.js", []byte("x"))
	write(t, root, "src/a.js", []byte("x"))
	files, _, cov := collect(root, Options{})
	if _, ok := files["node_modules/lib/index.js"]; ok {
		t.Error("vendored file visited")
	}
	if s, ok := skipFor(cov, "node_modules"); !ok || s.Reason != "excluded-dir" {
		t.Errorf("node_modules skip = %+v, %v", s, ok)
	}
	n := 0
	for _, s := range cov.Skipped {
		if s.Reason == "excluded-dir" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("excluded-dir skips = %d, want 1", n)
	}
	files, _, cov = collect(root, Options{IncludeVendored: true})
	if _, ok := files["node_modules/lib/index.js"]; !ok {
		t.Error("IncludeVendored did not visit node_modules")
	}
	if _, ok := skipFor(cov, "node_modules"); ok {
		t.Error("unexpected excluded-dir skip with IncludeVendored")
	}
}

func TestWalkSymlinkLoop(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/f.py", []byte("x"))
	if err := os.Symlink("..", filepath.Join(root, "a", "loop")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	done := make(chan struct{})
	var order []string
	var cov finding.Coverage
	go func() {
		_, order, cov = collect(root, Options{})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("walk did not finish")
	}
	if s, ok := skipFor(cov, "a/loop"); !ok || s.Reason != "symlink" {
		t.Errorf("a/loop skip = %+v, %v", s, ok)
	}
	seen := map[string]bool{}
	for _, r := range order {
		if seen[r] {
			t.Errorf("%s visited twice", r)
		}
		seen[r] = true
	}
}

func TestWalkSymlinkRoot(t *testing.T) {
	real := t.TempDir()
	write(t, real, "a.py", []byte("x"))
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	files, _, _ := collect(link, Options{})
	if _, ok := files["a.py"]; !ok {
		t.Error("explicit symlinked root not walked")
	}
}

func TestWalkTooLargeAndBinary(t *testing.T) {
	root := t.TempDir()
	write(t, root, "big.js", bytes.Repeat([]byte("a"), 3<<20))
	write(t, root, "bin.c", append([]byte("int x;\x00\x01"), bytes.Repeat([]byte("a"), 100)...))
	write(t, root, "ok.c", []byte("int x;"))
	files, _, cov := collect(root, Options{})
	if s, ok := skipFor(cov, "big.js"); !ok || s.Reason != "too-large" {
		t.Errorf("big.js skip = %+v, %v", s, ok)
	}
	if s, ok := skipFor(cov, "bin.c"); !ok || s.Reason != "binary" {
		t.Errorf("bin.c skip = %+v, %v", s, ok)
	}
	if _, ok := files["big.js"]; ok {
		t.Error("big.js visited")
	}
	if _, ok := files["ok.c"]; !ok {
		t.Error("ok.c not visited")
	}
	for _, s := range cov.Skipped {
		if !finding.ValidSkipReason(s.Reason) {
			t.Errorf("invalid reason %q", s.Reason)
		}
	}
}

func TestWalkUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix non-root")
	}
	root := t.TempDir()
	write(t, root, "secret.py", []byte("x"))
	write(t, root, "d/in.py", []byte("x"))
	write(t, root, "id_unclaimed", []byte("-----BEGIN PRIVATE KEY-----\n"))
	if err := os.Chmod(filepath.Join(root, "secret.py"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "id_unclaimed"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "d"), 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(root, "d"), 0o755)
	_, _, cov := collect(root, Options{})
	if s, ok := skipFor(cov, "secret.py"); !ok || s.Reason != "unreadable" {
		t.Errorf("secret.py skip = %+v, %v", s, ok)
	}
	if s, ok := skipFor(cov, "d"); !ok || s.Reason != "unreadable" {
		t.Errorf("d skip = %+v, %v", s, ok)
	}
	// An unclaimed file that cannot be opened may be a key: it is unreadable,
	// not a file type nobody examines.
	if s, ok := skipFor(cov, "id_unclaimed"); !ok || s.Reason != "unreadable" {
		t.Errorf("id_unclaimed skip = %+v, %v", s, ok)
	}
}

func TestWalkRelPathsSlash(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a/b/c.py", []byte("x"))
	write(t, root, "a/b/d.txt", []byte("x"))
	files, _, cov := collect(root, Options{})
	for rel := range files {
		if strings.Contains(rel, `\`) {
			t.Errorf("rel %q has backslash", rel)
		}
	}
	if _, ok := files["a/b/c.py"]; !ok {
		t.Error("missing a/b/c.py")
	}
	if _, ok := skipFor(cov, "a/b/d.txt"); !ok {
		t.Error("skip path not slash-relative")
	}
}

func TestWalkCoverageCountsMatch(t *testing.T) {
	root := t.TempDir()
	regular := 0
	mk := func(rel string, data []byte) {
		write(t, root, rel, data)
		regular++
	}
	mk("a.py", []byte("x"))
	mk("go.mod", []byte("m"))
	mk("k.key", []byte("k"))
	mk("readme.md", []byte("x"))
	mk("src/b.js", []byte("x"))
	mk("big.go", bytes.Repeat([]byte("a"), 3<<20))
	mk("bin.h", []byte{0, 1, 2})
	mk("deep/er/x.bin", []byte("x"))
	if err := os.MkdirAll(filepath.Join(root, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.py", filepath.Join(root, "alink.py")); err != nil { // not a regular file
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, _, cov := collect(root, Options{})
	fileSkips := 0
	for _, s := range cov.Skipped {
		if s.Reason != "excluded-dir" && s.Reason != "symlink" {
			fileSkips++
		}
	}
	if cov.FilesRead+fileSkips != regular {
		t.Errorf("FilesRead %d + skips %d != %d regular files; skipped=%+v", cov.FilesRead, fileSkips, regular, cov.Skipped)
	}
}

func TestReadFileTooLarge(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.js")
	if err := os.WriteFile(p, bytes.Repeat([]byte("a"), 100), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(p, 99); err != errTooLarge {
		t.Errorf("max 99: err = %v, want errTooLarge", err)
	}
	if d, err := readFile(p, 100); err != nil || len(d) != 100 {
		t.Errorf("max 100: len=%d err=%v", len(d), err)
	}
}

func TestWalkUnclaimedPEMSniff(t *testing.T) {
	root := t.TempDir()
	pem := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n")
	write(t, root, "id_rsa", pem)
	write(t, root, "server.key.bak", pem)
	write(t, root, "notes.txt", []byte("plain"))
	write(t, root, "bin.dat", append([]byte("\x00"), pem...))
	files, _, cov := collect(root, Options{})
	for _, rel := range []string{"id_rsa", "server.key.bak"} {
		if f, ok := files[rel]; !ok || f.Kind != "keymaterial" || len(f.Data) == 0 {
			t.Errorf("%s: %+v ok=%v", rel, f, ok)
		}
	}
	for _, rel := range []string{"notes.txt", "bin.dat"} {
		if _, ok := files[rel]; ok {
			t.Errorf("%s visited", rel)
		}
		if s, ok := skipFor(cov, rel); !ok || s.Reason != "type-not-claimed" {
			t.Errorf("%s skip = %+v", rel, s)
		}
	}
	if cov.FilesRead != 2 {
		t.Errorf("FilesRead = %d", cov.FilesRead)
	}
}

func TestWalkExcludesOwnOutput(t *testing.T) {
	root := t.TempDir()
	write(t, root, "rsa-scan-output/2026-12-06/inventory.cbom.json", []byte("{}"))
	write(t, root, "a.py", []byte("x"))
	files, _, cov := collect(root, Options{})
	if _, ok := files["rsa-scan-output/2026-12-06/inventory.cbom.json"]; ok {
		t.Error("own output visited")
	}
	if s, ok := skipFor(cov, "rsa-scan-output"); !ok || s.Reason != "excluded-dir" {
		t.Errorf("skip = %+v, %v", s, ok)
	}
	files, _, cov = collect(root, Options{IncludeVendored: true})
	if _, ok := files["rsa-scan-output/2026-12-06/inventory.cbom.json"]; ok {
		t.Error("own output visited with IncludeVendored")
	}
	if s, ok := skipFor(cov, "rsa-scan-output"); !ok || s.Reason != "excluded-dir" {
		t.Errorf("IncludeVendored skip = %+v, %v", s, ok)
	}
}
