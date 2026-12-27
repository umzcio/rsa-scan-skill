package code

import (
	"strings"
	"testing"
)

func evidenceOf(t *testing.T, lang, src string) []string {
	t.Helper()
	var out []string
	for _, f := range DetectSource(File{Rel: "f", Data: []byte(src), Kind: FileKind("source:" + lang)}) {
		out = append(out, f.Evidence)
	}
	if len(out) == 0 {
		t.Fatalf("%s: no findings in %q", lang, src)
	}
	return out
}

// The eight wide detectors match across unrelated code between the call and
// the algorithm name. A positional literal in that gap never reaches
// evidence: with the name on the same line or on a look-ahead line, on short
// and long lines, and in a chained or enclosing call.
func TestWideDetectorsMaskGapLiterals(t *testing.T) {
	pad := strings.Repeat(" ", 420)
	js := map[string]string{"subtle-rsa": `"RSASSA-PKCS1-v1_5"`, "subtle-rsa-oaep": `"RSA-OAEP"`, "subtle-ecdsa": `"ECDSA"`, "subtle-ecdh": `"ECDH"`}
	php := map[string]string{"pkey-rsa": "OPENSSL_KEYTYPE_RSA", "pkey-ec": "OPENSSL_KEYTYPE_EC", "pkey-dh": "OPENSSL_KEYTYPE_DH", "pkey-dsa": "OPENSSL_KEYTYPE_DSA"}
	for lang, set := range map[string]map[string]string{"javascript": js, "php": php} {
		for id, name := range set {
			call := `crypto.subtle.generateKey(wrap('MARKER1'), "MARKER2", {name: ` + name + `})`
			chained := `crypto.subtle.generateKey(alg).then(k => seal(k, 'MARKER1')).then(() => use(` + name + `))`
			if lang == "php" {
				call = `openssl_pkey_export(openssl_pkey_new(['x' => 'MARKER1', "private_key_type" => ` + name + `]), $out, 'MARKER2')`
				chained = `openssl_pkey_new([wrap("MARKER1"), "private_key_type" => ` + name + `])`
			}
			for _, src := range []string{
				call + "\n",
				pad + call + pad + "\n",
				strings.Replace(call, name, "\n"+name, 1) + "\n",
				strings.Replace(call, name, "\n\n\n"+name, 1) + "\n",
				chained + "\n",
			} {
				for _, ev := range evidenceOf(t, lang, src) {
					if strings.Contains(ev, "MARKER") {
						t.Errorf("%s: %q leaks in %q", id, src[:min(len(src), 80)], ev)
					}
				}
			}
		}
	}
	// The algorithm name itself stays readable.
	if ev := evidenceOf(t, "javascript", `crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign"])`+"\n"); !strings.Contains(ev[0], `"ECDSA"`) || strings.Contains(ev[0], "P-256") {
		t.Errorf("evidence %q", ev[0])
	}
	// A longer literal that merely contains the name is not an algorithm name.
	if ev := evidenceOf(t, "javascript", `crypto.subtle.generateKey(a).then(k => f(k, "myECDSApassMARKER"))`+"\n"); strings.Contains(ev[0], "MARKER") {
		t.Errorf("evidence %q", ev[0])
	}
}

// A marker secret before and after the match never appears, whatever the
// language's string syntax does to the line.
func TestEvidenceFailsClosedPerLanguage(t *testing.T) {
	for lang, src := range map[string]string{
		"rust":       `fn k(p: &'static str) { let s = "MARKER"; let k = RsaPrivateKey::new(&mut rng, 2048); f("MARKER") }`,
		"csharp":     `var d = @"C:\MARKER\"; var r = RSA.Create(2048); Use("MARKER");`,
		"go":         "p := `MARKER\\`; k, _ := rsa.GenerateKey(rand.Reader, 2048); q := `MARKER`",
		"python":     `c = """{"password": "MARKER"}"""; k = rsa.generate_private_key(65537, 2048); d = """MARKER"""`,
		"kotlin":     `val s = """MARKER"""; val g = KeyPairGenerator.getInstance("RSA"); val t = """MARKER"""`,
		"cpp":        `int n = 1'000; f("MARKER"); RSA_generate_key_ex(r, 2048, e, 0); g("MARKER");`,
		"javascript": `f('MARKER'); crypto.generateKeyPairSync('rsa', {modulusLength: 2048}); // don't "MARKER"`,
	} {
		for _, ev := range evidenceOf(t, lang, src+"\n") {
			if strings.Contains(ev, "MARKER") || ev == "" {
				t.Errorf("%s: evidence %q", lang, ev)
			}
		}
	}
}

// A raw key written as numbers on the line of a key constructor is not
// copied: not as an array of any base, and not on a long line.
func TestEvidenceOmitsByteArrays(t *testing.T) {
	dec := "77, 201, 13, 250, 9, 44, 131, 6, 190, 23, 58, 241, 99, 170, 12, 205, 31, 87, 144, 3, 222, 61, 119, 8, 236, 45, 162, 18, 93, 207, 54, 129"
	hex := "0x4d, 0xc9, 0x0d, 0xfa, 0x09, 0x2c, 0x83, 0x06, 0xbe, 0x17, 0x3a, 0xf1, 0x63, 0xaa, 0x0c, 0xcd"
	pad := strings.Repeat(" ", 420)
	for lang, src := range map[string]string{
		"python": `k = Ed25519PrivateKey.from_private_bytes(bytes([` + dec + `]))`,
		"rust":   `let k = ed25519_dalek::SigningKey::from_bytes(&[` + strings.ReplaceAll(dec, ",", "u8,") + `]);`,
		"c":      `unsigned char k[] = {` + hex + `}; EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, 0, k, 32);`,
		"swift":  `let k = try Curve25519.Signing.PrivateKey(rawRepresentation: [` + dec + `] as [UInt8])`,
		"go":     `k := ed25519.NewKeyFromSeed([]byte{` + hex + `}); _, _ = rsa.GenerateKey(r, 2048)`,
		"java":   `byte[] k = {(byte)0x4d, (byte)0xc9, (byte)0x0d, (byte)0xfa, (byte)0x09, (byte)0x2c, (byte)0x83, (byte)0x06}; KeyPairGenerator.getInstance("RSA").initialize(2048);`,
	} {
		for _, line := range []string{src, pad + src + pad} {
			for _, ev := range evidenceOf(t, lang, line+"\n") {
				for _, run := range []string{"201, 13", "0xc9, 0x0d", "201u8", "(byte)0xc9"} {
					if strings.Contains(ev, run) {
						t.Errorf("%s: %q in evidence %q", lang, run, ev)
					}
				}
			}
		}
	}
	// An ordinary argument such as a key size stays visible.
	if ev := evidenceOf(t, "go", "k, _ := rsa.GenerateKey(rand.Reader, 2048)\n"); !strings.Contains(ev[0], "2048") {
		t.Errorf("evidence %q", ev[0])
	}
	// Key-type detectors show the matched token alone.
	if ev := evidenceOf(t, "python", "k = X25519PrivateKey.from_private_bytes(seed_value)\n"); ev[0] != "X25519PrivateKey" {
		t.Errorf("evidence %q", ev[0])
	}
}

// A named value that redaction removes from the original line is removed
// from the masked line too.
func TestEvidenceKeepsNameBasedRedaction(t *testing.T) {
	ev := evidenceOf(t, "go", "password := MARKERvalue; k, _ := rsa.GenerateKey(r, 2048)\n")
	if strings.Contains(ev[0], "MARKER") {
		t.Errorf("evidence %q", ev[0])
	}
}
