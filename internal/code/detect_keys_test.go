package code

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func certDER(t *testing.T, k *rsa.PrivateKey, ca bool) []byte {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC),
		IsCA: ca, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func certPEM(t *testing.T, k *rsa.PrivateKey, ca bool) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER(t, k, ca)})
}

func keyPEM(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func TestDetectKeysCertificate(t *testing.T) {
	k := testKey(t)
	data := append([]byte("# leading comment\n"), certPEM(t, k, true)...)
	got, skips := DetectKeys(File{Rel: "certs/ca.pem", Kind: "keymaterial", Data: data})
	if len(skips) != 0 || len(got) != 1 {
		t.Fatalf("%+v %+v", got, skips)
	}
	f := got[0]
	if f.Use != "certificate" || f.Detector != "code.key.certificate" || f.Algorithm != "RSA" || f.KeySize != 2048 ||
		f.Evidence != "-----BEGIN CERTIFICATE-----" || f.Line != 2 {
		t.Errorf("%+v", f)
	}
	a := f.Attrs
	if a["isCA"] != "true" || a["notAfter"] != "2031-01-02T03:04:05Z" || !strings.HasPrefix(a["fingerprint"], "SHA256:") ||
		!strings.Contains(a["subject"], "test.example") || a["issuer"] == "" || a["sigAlgorithm"] != "SHA256-RSA" {
		t.Errorf("attrs %v", a)
	}
}

func TestDetectKeysDERCertificate(t *testing.T) {
	got, skips := DetectKeys(File{Rel: "c.der", Kind: "keymaterial", Data: certDER(t, testKey(t), false)})
	if len(skips) != 0 || len(got) != 1 || got[0].Use != "certificate" || got[0].Attrs["isCA"] != "false" || got[0].Line != 0 {
		t.Fatalf("%+v %+v", got, skips)
	}
}

func TestDetectKeysPrivateKeyEvidenceIsLabel(t *testing.T) {
	got, _ := DetectKeys(File{Rel: "k.pem", Kind: "keymaterial", Data: keyPEM(testKey(t))})
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	f := got[0]
	if f.Use != "key-material" || f.Detector != "code.key.private-key" || f.Evidence != "-----BEGIN RSA PRIVATE KEY-----" ||
		f.KeySize != 2048 || f.Line != 1 || f.Attrs["fingerprint"] == "" {
		t.Errorf("%+v", f)
	}
}

func TestDetectKeysPKCS12Skipped(t *testing.T) {
	got, skips := DetectKeys(File{Rel: "store.P12", Kind: "keymaterial", Data: []byte{0x30, 0x82, 0x00}})
	if len(got) != 0 || len(skips) != 1 || skips[0].Reason != "encrypted" || skips[0].Detail != "PKCS#12 not parsed" || skips[0].Path != "store.P12" {
		t.Fatalf("%+v %+v", got, skips)
	}
}

func TestDetectKeysMalformedKeyFileSkipped(t *testing.T) {
	_, skips := DetectKeys(File{Rel: "bad.pem", Kind: "keymaterial", Data: []byte("nothing here\n")})
	if len(skips) != 1 || skips[0].Reason != "malformed" {
		t.Fatalf("%+v", skips)
	}
}

func TestDetectKeysEmbeddedInSourceAndNoise(t *testing.T) {
	src := File{Rel: "a.py", Kind: "source:python", Data: append([]byte("K = '''\n"), append(keyPEM(testKey(t)), []byte("'''\n")...)...)}
	got, _ := DetectKeys(src)
	if len(got) != 1 || got[0].Line != 2 || got[0].Evidence != "-----BEGIN RSA PRIVATE KEY-----" {
		t.Fatalf("%+v", got)
	}
	// A bare mention in code is not a finding and not a skip.
	got, skips := DetectKeys(File{Rel: "b.py", Kind: "source:python", Data: []byte(`s.startswith("-----BEGIN ")`)})
	if got != nil || skips != nil {
		t.Fatalf("%+v %+v", got, skips)
	}
	if got, _ := DetectKeys(File{Rel: "c.py", Kind: "source:python", Data: []byte("x = 1")}); got != nil {
		t.Fatal(got)
	}
}

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestScanEndToEnd(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "src/gen.py", "key = rsa.generate_private_key(65537, 2048)\n")
	writeFile(t, root, "deploy/nginx.conf", "server {\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
	writeFile(t, root, "package.json", "{\n  \"dependencies\": {\"jsonwebtoken\": \"^9.0.0\"}\n}\n")
	writeFile(t, root, "certs/server.pem", string(certPEM(t, testKey(t), false)))

	got, cov := Scan(root, Options{})
	if len(got) != 5 || cov.FilesRead != 4 || len(cov.Skipped) != 0 {
		t.Fatalf("findings=%d filesRead=%d skipped=%v\n%+v", len(got), cov.FilesRead, cov.Skipped, got)
	}
	ids := map[string]bool{}
	byDet := map[string]int{}
	for _, f := range got {
		if f.ID == "" || ids[f.ID] {
			t.Errorf("bad or duplicate id %q", f.ID)
		}
		ids[f.ID] = true
		byDet[f.Detector]++
	}
	if byDet["code.config.nginx"] != 2 || byDet["code.dep.jsonwebtoken"] != 1 || byDet["code.key.certificate"] != 1 || len(byDet) != 4 {
		t.Errorf("detectors: %v", byDet)
	}
}

func TestScanNeverEmitsPrivateKey(t *testing.T) {
	root := t.TempDir()
	k := testKey(t)
	body := keyPEM(k)
	writeFile(t, root, "id_rsa", string(body))
	writeFile(t, root, "app.py", "KEY = '''"+string(body)+"'''\n")
	got, _ := Scan(root, Options{})
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, f := range got {
		if f.Use != "key-material" {
			t.Errorf("%+v", f)
		}
	}
	js, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	b64 := strings.Join(strings.Split(strings.TrimSpace(string(body)), "\n")[1:4], "")
	for _, frag := range []string{b64[:40], b64[40:80]} {
		if strings.Contains(string(js), frag) {
			t.Fatalf("key body leaked: %s", frag)
		}
	}
	if strings.Contains(string(js), "MIIE") {
		t.Fatal("DER prefix leaked")
	}
}

func TestScanPKCS12Coverage(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "store.pfx", "\x30\x82\x01")
	got, cov := Scan(root, Options{})
	if len(got) != 0 || cov.FilesRead != 1 || len(cov.Skipped) != 1 || cov.Skipped[0].Reason != "encrypted" {
		t.Fatalf("%+v %+v", got, cov)
	}
}

func TestDetectKeysECParametersPairing(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(k)
	params := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	data := append(params, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)
	got, _ := DetectKeys(File{Rel: "ec.pem", Kind: "keymaterial", Data: data})
	if len(got) != 1 || got[0].Evidence != "-----BEGIN EC PRIVATE KEY-----" || got[0].Line != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestDetectKeysDecoyBeginDoesNotHideRealKey(t *testing.T) {
	src := "if not s.startswith(\"-----BEGIN \"): pass\nX = '-----BEGIN CERTIFICATE-----'\n# padding\n" +
		string(keyPEM(testKey(t))) + "marker = '-----END CERTIFICATE-----'\n"
	got, _ := DetectKeys(File{Rel: "a.py", Kind: "source:python", Data: []byte(src)})
	if len(got) != 1 || got[0].Detector != "code.key.private-key" || got[0].Line != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestDetectKeysEncryptedUnknownAlgorithmRecordsSkip(t *testing.T) {
	blk := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("opaque")})
	fs, skips := DetectKeys(File{Rel: "k/enc.pem", Data: blk, Kind: "keymaterial"})
	if len(fs) != 1 || fs[0].Algorithm != "" || fs[0].Attrs["encrypted"] != "true" {
		t.Fatalf("findings %+v", fs)
	}
	if len(skips) != 1 || skips[0].Path != "k/enc.pem" || skips[0].Reason != "encrypted" {
		t.Fatalf("skips %+v", skips)
	}
	// An encrypted key whose algorithm is still visible is not a gap.
	legacy := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{
		"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00112233445566778899AABBCCDDEEFF"}, Bytes: []byte("opaque")})
	fs, skips = DetectKeys(File{Rel: "k/legacy.pem", Data: legacy, Kind: "keymaterial"})
	if len(fs) != 1 || fs[0].Algorithm != "RSA" || len(skips) != 0 {
		t.Fatalf("legacy: %+v %+v", fs, skips)
	}
}
