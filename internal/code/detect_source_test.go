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
			{"code.php.pkey-rsa", "RSA", 2, 4096, "", sig},
			{"code.php.pkey-ec", "ECDSA", 3, 0, "P-256", sig},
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

func TestDetectSourceProbes(t *testing.T) {
	const sig, kx, enc = finding.Use("signature"), finding.Use("key-exchange"), finding.Use("encryption")
	tests := []struct {
		name, kind, src string
		want            []want
	}{
		{"size from the call, not an earlier literal", "source:python",
			"buf = bytearray(4096); k = rsa.generate_private_key(65537, 3072)\n",
			[]want{{"code.python.rsa-generate", "RSA", 1, 3072, "", sig}}},
		{"size does not leak from a following statement", "source:python",
			"k = RSA.generate(\n    2048)\nbuf = bytearray(4096)\nfrom Crypto.PublicKey import RSA\nx = 8192\n",
			[]want{{"code.python.rsa-pycrypto", "RSA", 1, 2048, "", sig}, {"code.python.rsa-pycrypto", "RSA", 4, 0, "", sig}}},
		{"python multi-line size", "source:python",
			"k = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=2048,\n)\nbuf = bytearray(4096)\n",
			[]want{{"code.python.rsa-generate", "RSA", 1, 2048, "", sig}}},
		{"js multi-line keypair", "source:javascript",
			"crypto.generateKeyPairSync(\n  'rsa', {\n  modulusLength: 2048,\n})\n",
			[]want{{"code.javascript.rsa-keypair", "RSA", 1, 2048, "", sig}}},
		{"js multi-line subtle", "source:typescript",
			"await crypto.subtle.generateKey(\n  { name: \"RSA-OAEP\", modulusLength: 4096 },\n  true, [\"encrypt\"])\n",
			[]want{{"code.javascript.subtle-rsa-oaep", "RSA", 1, 4096, "", enc}}},
		{"webcrypto RSASSA", "source:javascript",
			"await subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048 }, true, ['sign']);\n",
			[]want{{"code.javascript.subtle-rsa", "RSA", 1, 2048, "", sig}}},
		{"java SHA3 and PSS signatures", "source:java",
			"Signature.getInstance(\"SHA3-256withRSA\");\nSignature.getInstance(\"RSASSA-PSS\");\n",
			[]want{{"code.java.sig-rsa", "RSA", 1, 0, "", sig}, {"code.java.sig-rsa", "RSA", 2, 0, "", sig}}},
		{"java non-literal key agreement", "source:kotlin",
			"val ka = KeyAgreement.getInstance(alg)\n",
			[]want{{"code.java.keyagreement", "ECDH", 1, 0, "", kx}}},
		{"rust ring spellings", "source:rust",
			"let a = ring::signature::Ed25519KeyPair::from_pkcs8(p);\nlet b = ring::signature::RsaKeyPair::from_pkcs8(p);\nlet c = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P384_SHA384_FIXED_SIGNING, r);\nstatic A: &dyn VerificationAlgorithm = &signature::RSA_PKCS1_2048_8192_SHA256;\n",
			[]want{
				{"code.rust.ring-ed25519", "EdDSA", 1, 0, "Ed25519", sig},
				{"code.rust.ring-rsa", "RSA", 2, 0, "", sig},
				{"code.rust.ring-ecdsa", "ECDSA", 3, 0, "P-384", sig},
				{"code.rust.ring-rsa", "RSA", 4, 2048, "", sig},
			}},
		{"go tls groups", "source:go",
			"c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\nc.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}\nc.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768}\nc.CurvePreferences = []tls.CurveID{tls.CurveP256}\nc.CurvePreferences = []tls.CurveID{tls.X25519}\n",
			[]want{
				{"code.go.x25519mlkem768", "X25519MLKEM768", 1, 0, "", kx},
				{"code.go.secp384r1mlkem1024", "SecP384r1MLKEM1024", 2, 0, "", kx},
				{"code.go.secp256r1mlkem768", "SecP256r1MLKEM768", 3, 0, "", kx},
				{"code.go.tls-curve", "ECDH", 4, 0, "P-256", kx},
				{"code.go.tls-x25519", "X25519", 5, 0, "X25519", kx},
			}},
		{"go mldsa", "source:go", "k, _ := mldsa.GenerateKey87()\n",
			[]want{{"code.go.mldsa", "ML-DSA", 1, 87, "", sig}}},
		{"c EVP_RSA_gen", "source:c", "EVP_PKEY *k = EVP_RSA_gen(2048);\n",
			[]want{{"code.c.evp-rsa-gen", "RSA", 1, 2048, "", sig}}},
		{"c oqs ml_kem", "source:c", "OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n",
			[]want{{"code.c.mlkem", "ML-KEM", 1, 768, "", kx}}},
		{"php default rsa", "source:php",
			"$k = openssl_pkey_new([\n  'private_key_bits' => 2048,\n]);\n",
			[]want{{"code.php.pkey-rsa", "RSA", 1, 2048, "", sig}}},
		{"java two-statement rsa size", "source:java",
			"KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\nkpg.initialize(2048);\n",
			[]want{{"code.java.rsa-keypair", "RSA", 1, 2048, "", sig}}},
		{"java two-statement ec curve", "source:java",
			"KeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\ng.initialize(new ECGenParameterSpec(\"secp384r1\"));\n",
			[]want{{"code.java.ec-keypair", "ECDSA", 1, 0, "P-384", sig}}},
		{"java two-statement does not bleed into the next generator", "source:java",
			"KeyPairGenerator a = KeyPairGenerator.getInstance(\"RSA\");\nKeyPairGenerator b = KeyPairGenerator.getInstance(\"DSA\");\nb.initialize(1024);\n",
			[]want{{"code.java.rsa-keypair", "RSA", 1, 0, "", sig}, {"code.java.dsa-keypair", "DSA", 2, 1024, "", sig}}},
		{"c rsa keygen bits on the next statement", "source:c",
			"EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);\nEVP_PKEY_CTX_set_rsa_keygen_bits(c, 3072);\n",
			[]want{{"code.c.evp-pkey-rsa", "RSA", 1, 3072, "", sig}}},
		{"php config variable with EC keytype", "source:php",
			"$config = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];\n$k = openssl_pkey_new($config);\n",
			[]want{{"code.php.keytype-ec", "ECDSA", 1, 0, "P-256", sig}}},
		{"php config variable with RSA keytype", "source:php",
			"$config = ['private_key_type' => OPENSSL_KEYTYPE_RSA];\n$k = openssl_pkey_new($config);\n",
			[]want{{"code.php.keytype-rsa", "RSA", 1, 0, "", sig}}},
		{"php empty call defaults to RSA", "source:php",
			"$k = openssl_pkey_new();\n",
			[]want{{"code.php.pkey-rsa", "RSA", 1, 0, "", sig}}},
		{"hybrid name beats plain ML-KEM", "source:python", "groups = ['X25519MLKEM768']\n",
			[]want{{"code.python.x25519mlkem768", "X25519MLKEM768", 1, 0, "", kx}}},
		{"rust MlKem768", "source:rust", "use ml_kem::MlKem768;\n",
			[]want{{"code.rust.mlkem", "ML-KEM", 1, 768, "", kx}}},
		{"generic ML-KEM and ML-DSA parameters", "source:python",
			"a = 'ML-KEM-768'\nb = 'MLKEM1024'\nc = 'ML_KEM_512'\nd = 'MLDSA65'\ne = 'ml_dsa_87'\nf = 'ML-DSA-44'\ng = 'ML-KEM'\nh = 'ML-DSA'\n",
			[]want{
				{"code.python.mlkem", "ML-KEM", 1, 768, "", kx},
				{"code.python.mlkem", "ML-KEM", 2, 1024, "", kx},
				{"code.python.mlkem", "ML-KEM", 3, 512, "", kx},
				{"code.python.mldsa", "ML-DSA", 4, 65, "", sig},
				{"code.python.mldsa", "ML-DSA", 5, 87, "", sig},
				{"code.python.mldsa", "ML-DSA", 6, 44, "", sig},
				{"code.python.mlkem", "ML-KEM", 7, 0, "", kx},
				{"code.python.mldsa", "ML-DSA", 8, 0, "", sig},
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectSource(File{Rel: "x", Data: []byte(tc.src), Kind: FileKind(tc.kind)})
			if len(got) != len(tc.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(got), len(tc.want), got)
			}
			for i, w := range tc.want {
				g := got[i]
				if g.Detector != w.id || g.Algorithm != w.alg || g.Line != w.line || g.KeySize != w.size ||
					g.Curve != w.curve || g.Use != w.use {
					t.Errorf("finding %d = %s %s line %d size %d curve %q use %s; want %+v", i, g.Detector, g.Algorithm, g.Line, g.KeySize, g.Curve, g.Use, w)
				}
			}
		})
	}
}

func TestDetectInferredKeyAgreementAttr(t *testing.T) {
	got := DetectSource(File{Rel: "A.java", Data: []byte("KeyAgreement.getInstance(alg);\nKeyAgreement.getInstance(\"DH\");\n"), Kind: "source:java"})
	if len(got) != 2 || got[0].Attrs["algorithmInferred"] != "true" || got[1].Attrs != nil || got[1].Algorithm != "DH" {
		t.Fatalf("%+v", got)
	}
}
