package code

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"rsascan/internal/finding"
)

// leaks reports the first 8-byte run of secret that appears in any finding's
// evidence or attributes.
func leaks(fs []finding.Finding, secret string) string {
	for _, f := range fs {
		text := f.Evidence
		for k, v := range f.Attrs {
			text += " " + k + "=" + v
		}
		for i := 0; i+8 <= len(secret); i++ {
			if strings.Contains(text, secret[i:i+8]) {
				return f.Detector + ": " + f.Evidence
			}
		}
	}
	return ""
}

func ecJWK(t *testing.T) (line []byte, d string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding
	d = enc.EncodeToString(k.D.FillBytes(make([]byte, 32)))
	b, _ := json.Marshal(map[string]string{"alg": "ES256", "crv": "P-256", "d": d, "kty": "EC",
		"x": enc.EncodeToString(k.X.FillBytes(make([]byte, 32))), "y": enc.EncodeToString(k.Y.FillBytes(make([]byte, 32)))})
	return b, d
}

func TestNoJWKPrivateMaterialInEvidence(t *testing.T) {
	for i := 0; i < 50; i++ {
		b, d := ecJWK(t)
		got := DetectConfig(File{Rel: "jwk.json", Data: b, Kind: "config:json"})
		if len(got) == 0 {
			t.Fatal("json: no JWT finding")
		}
		if l := leaks(got, d); l != "" {
			t.Fatalf("json leaked d: %s", l)
		}
		js := []byte("const key = " + string(b) + "; module.exports = key;\n")
		got = append(DetectConfig(File{Rel: "jwk.js", Data: js, Kind: "source:javascript"}),
			DetectSource(File{Rel: "jwk.js", Data: js, Kind: "source:javascript"})...)
		if len(got) == 0 {
			t.Fatal("js: no finding")
		}
		if l := leaks(got, d); l != "" {
			t.Fatalf("js leaked d: %s", l)
		}
	}
}

func TestNoPEMFragmentInWindowedEvidence(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	p := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	body := strings.Join(strings.Split(p, "\n")[1:], "")
	body = strings.TrimSuffix(body, "-----END PRIVATE KEY-----")
	esc := strings.ReplaceAll(p, "\n", `\n`)
	line := `const pair = { priv: "` + esc + `" }; const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });` + "\n"
	got := DetectSource(File{Rel: "a.js", Data: []byte(line), Kind: "source:javascript"})
	if len(got) == 0 {
		t.Fatal("no finding")
	}
	if !strings.Contains(got[0].Evidence, "generateKeyPairSync") {
		t.Errorf("window lost the match: %q", got[0].Evidence)
	}
	if l := leaks(got, body); l != "" {
		t.Fatalf("PEM body leaked: %s", l)
	}
}

// TestNoPositionalSecretInEvidence: string literals outside the matched crypto
// call are masked, so a positional passphrase or JWT signing secret on the
// same line never reaches evidence; the finding itself is still made.
func TestNoPositionalSecretInEvidence(t *testing.T) {
	const secret = "PosS3cr3tValue"
	cases := []struct{ rel, kind, line string }{
		{"k.rb", "source:ruby", `key = OpenSSL::PKey::RSA.new(File.read(path), 'PosS3cr3tValue')`},
		{"t.js", "source:javascript", `const tok = jwt.sign(payload, "PosS3cr3tValue", { algorithm: "RS256" })`},
		{"g.js", "source:javascript", `generateKeyPairSync('rsa', { modulusLength: 2048, passphrase: 'PosS3cr3tValue' })`},
	}
	for _, c := range cases {
		f := File{Rel: c.rel, Data: []byte(c.line + "\n"), Kind: FileKind(c.kind)}
		got := append(DetectSource(f), DetectConfig(f)...)
		if len(got) == 0 {
			t.Errorf("%s: no finding", c.rel)
			continue
		}
		if l := leaks(got, secret); l != "" {
			t.Errorf("%s: secret in evidence: %s", c.rel, l)
		}
	}
}
