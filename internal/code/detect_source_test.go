package code

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"rsascan/internal/finding"
)

func loadFixture(t *testing.T, name, kind string) File {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "src", name))
	if err != nil {
		t.Fatal(err)
	}
	return File{Rel: "src/" + name, Abs: filepath.Join("testdata", "src", name), Data: data, Kind: FileKind(kind)}
}

type want struct {
	id, alg string
	line    int
	size    int
	curve   string
	use     finding.Use
}

func TestDetectSourceTable(t *testing.T) {
	const sig, kx, enc = finding.Use("signature"), finding.Use("key-exchange"), finding.Use("encryption")
	tests := []struct {
		file, kind string
		want       []want
	}{
		{"sample.py", "source:python", []want{
			{"code.python.rsa-generate", "RSA", 3, 2048, "", sig},
			{"code.python.ec-generate", "ECDSA", 4, 0, "P-256", sig},
			{"code.python.x25519", "X25519", 5, 0, "X25519", kx},
			{"code.python.ed25519", "EdDSA", 6, 0, "Ed25519", sig},
			{"code.python.dh-parameters", "DH", 7, 2048, "", kx},
			{"code.python.rsa-pycrypto", "RSA", 8, 0, "", sig},
		}},
		{"sample.js", "source:javascript", []want{
			{"code.javascript.rsa-keypair", "RSA", 2, 4096, "", sig},
			{"code.javascript.ec-keypair", "ECDSA", 3, 0, "P-256", sig},
			{"code.javascript.ecdh", "ECDH", 4, 0, "P-384", kx},
			{"code.javascript.dh", "DH", 5, 2048, "", kx},
			{"code.javascript.subtle-rsa-oaep", "RSA", 6, 2048, "", enc},
			{"code.javascript.ec-keypair", "ECDSA", 7, 0, "", sig},
			{"code.javascript.ed25519-keypair", "EdDSA", 8, 0, "Ed25519", sig},
			{"code.javascript.x25519-keypair", "X25519", 9, 0, "X25519", kx},
			{"code.javascript.subtle-ecdsa", "ECDSA", 10, 0, "P-384", sig},
		}},
		{"sample.ts", "source:typescript", []want{
			{"code.javascript.rsa-keypair", "RSA", 1, 2048, "", sig},
		}},
		{"sample.go", "source:go", []want{
			{"code.go.rsa-generate", "RSA", 4, 3072, "", sig},
			{"code.go.ecdsa-generate", "ECDSA", 5, 0, "P-384", sig},
			{"code.go.ecdh-x25519", "X25519", 6, 0, "X25519", kx},
			{"code.go.ecdh", "ECDH", 7, 0, "P-256", kx},
			{"code.go.ed25519", "EdDSA", 8, 0, "Ed25519", sig},
			{"code.go.mlkem", "ML-KEM", 9, 768, "", kx},
			{"code.go.mlkem", "ML-KEM", 10, 1024, "", kx},
		}},
		{"Sample.java", "source:java", []want{
			{"code.java.rsa-keypair", "RSA", 2, 2048, "", sig},
			{"code.java.ec-keypair", "ECDSA", 3, 0, "P-256", sig},
			{"code.java.ecdh-agreement", "ECDH", 4, 0, "", kx},
			{"code.java.sig-rsa", "RSA", 5, 0, "", sig},
			{"code.java.sig-ecdsa", "ECDSA", 6, 0, "", sig},
		}},
		{"Sample.kt", "source:kotlin", []want{
			{"code.java.dsa-keypair", "DSA", 1, 0, "", sig},
		}},
		{"Sample.cs", "source:csharp", []want{
			{"code.csharp.rsa-create", "RSA", 2, 3072, "", sig},
			{"code.csharp.rsa-provider", "RSA", 3, 2048, "", sig},
			{"code.csharp.ecdsa-create", "ECDSA", 4, 0, "P-256", sig},
			{"code.csharp.ecdh-create", "ECDH", 5, 0, "", kx},
		}},
		{"sample.rs", "source:rust", []want{
			{"code.rust.rsa-new", "RSA", 1, 2048, "", sig},
			{"code.rust.p-curve", "ECDSA", 2, 0, "P-256", sig},
			{"code.rust.p-curve-ecdh", "ECDH", 3, 0, "P-384", kx},
			{"code.rust.x25519-dalek", "X25519", 4, 0, "X25519", kx},
			{"code.rust.ed25519-dalek", "EdDSA", 5, 0, "Ed25519", sig},
			{"code.rust.ring-ecdsa", "ECDSA", 6, 0, "P-256", sig},
		}},
		{"sample.c", "source:c", []want{
			{"code.c.rsa-generate", "RSA", 1, 2048, "", sig},
			{"code.c.evp-pkey-ec", "ECDSA", 2, 0, "", sig},
			{"code.c.ec-key-curve", "ECDSA", 3, 0, "P-384", sig},
			{"code.c.evp-pkey-x25519", "X25519", 4, 0, "X25519", kx},
			{"code.c.dh-generate", "DH", 5, 0, "", kx},
		}},
		{"sample.cpp", "source:cpp", []want{
			{"code.c.evp-pkey-rsa", "RSA", 1, 0, "", sig},
		}},
		{"sample.php", "source:php", []want{
			{"code.php.keytype-rsa", "RSA", 2, 4096, "", sig},
			{"code.php.keytype-ec", "ECDSA", 3, 0, "P-256", sig},
		}},
		{"sample.rb", "source:ruby", []want{
			{"code.ruby.rsa", "RSA", 1, 2048, "", sig},
			{"code.ruby.ec", "ECDSA", 2, 0, "P-384", sig},
		}},
		{"sample.swift", "source:swift", []want{
			{"code.swift.ecdsa", "ECDSA", 1, 0, "P-256", sig},
			{"code.swift.ecdh", "ECDH", 2, 0, "P-384", kx},
			{"code.swift.ed25519", "EdDSA", 3, 0, "Ed25519", sig},
			{"code.swift.x25519", "X25519", 4, 0, "X25519", kx},
			{"code.swift.seckey-rsa", "RSA", 5, 4096, "", sig},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			got := DetectSource(loadFixture(t, tc.file, tc.kind))
			if len(got) != len(tc.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tc.want), got)
			}
			for i, w := range tc.want {
				g := got[i]
				if g.Detector != w.id || g.Algorithm != w.alg || g.Line != w.line || g.KeySize != w.size ||
					g.Curve != w.curve || g.Use != w.use {
					t.Errorf("finding %d = %s %s line %d size %d curve %q use %s; want %+v", i, g.Detector, g.Algorithm, g.Line, g.KeySize, g.Curve, g.Use, w)
				}
				if g.Surface != finding.Surface("code") || g.Control != finding.Control("you") || g.Path != "src/"+tc.file {
					t.Errorf("finding %d bad surface/control/path: %+v", i, g)
				}
				if g.Evidence == "" {
					t.Errorf("finding %d empty evidence", i)
				}
			}
		})
	}
}

func TestDetectNonSourceKind(t *testing.T) {
	f := loadFixture(t, "sample.py", "text")
	if got := DetectSource(f); got != nil {
		t.Fatalf("got %v", got)
	}
}

func idsByLine(fs []finding.Finding) map[int]string {
	m := map[int]string{}
	for _, f := range fs {
		m[f.Line] = f.ID
	}
	return m
}

func TestDetectInsertLineKeepsID(t *testing.T) {
	f := loadFixture(t, "sample.py", "source:python")
	a := DetectSource(f)
	finding.AssignIDs(a)
	f.Data = append([]byte("\n"), f.Data...)
	b := DetectSource(f)
	finding.AssignIDs(b)
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("len %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].ID != b[i].ID || a[i].ID == "" {
			t.Errorf("ID changed: %s -> %s", a[i].ID, b[i].ID)
		}
		if b[i].Line != a[i].Line+1 {
			t.Errorf("line %d -> %d", a[i].Line, b[i].Line)
		}
	}
}

func TestDetectCRLF(t *testing.T) {
	f := loadFixture(t, "sample.py", "source:python")
	a := DetectSource(f)
	finding.AssignIDs(a)
	f.Data = bytes.ReplaceAll(f.Data, []byte("\n"), []byte("\r\n"))
	b := DetectSource(f)
	finding.AssignIDs(b)
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("len %d vs %d", len(a), len(b))
	}
	ia, ib := idsByLine(a), idsByLine(b)
	for line, id := range ia {
		if ib[line] != id {
			t.Errorf("line %d: %s vs %s", line, id, ib[line])
		}
	}
}

func TestDetectMinifiedLongLine(t *testing.T) {
	pad := strings.Repeat("x", 512<<10)
	data := []byte(pad + `;crypto.generateKeyPairSync('rsa',{modulusLength:2048});` + pad)
	got := DetectSource(File{Rel: "app.min.js", Data: data, Kind: "source:javascript"})
	if len(got) != 1 {
		t.Fatalf("got %d findings", len(got))
	}
	if n := utf8.RuneCountInString(got[0].Evidence); n > 200 || !strings.Contains(got[0].Evidence, "generateKeyPairSync") {
		t.Fatalf("evidence %d runes: %q", n, got[0].Evidence)
	}
	if got[0].KeySize != 2048 || got[0].Line != 1 {
		t.Fatalf("%+v", got[0])
	}
}

func TestDetectOneFindingPerLinePerAlgorithm(t *testing.T) {
	src := "KeyPairGenerator.getInstance(\"EC\"); KeyPairGenerator.getInstance(\"EC\");\n"
	got := DetectSource(File{Rel: "A.java", Data: []byte(src), Kind: "source:java"})
	if len(got) != 1 {
		t.Fatalf("got %d", len(got))
	}
}
