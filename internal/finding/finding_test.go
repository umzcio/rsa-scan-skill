package finding

import (
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

func base(path, ev string, line int) Finding {
	return Finding{Surface: "code", Path: path, Line: line, Algorithm: "RSA", KeySize: 2048,
		Use: "signature", Control: "you", Detector: "code.python.rsa-generate", Evidence: ev}
}

func idSet(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	sort.Strings(out)
	return out
}

func TestIDStableAcrossOrder(t *testing.T) {
	a := []Finding{base("a.py", "one", 1), base("b.py", "two", 2), base("c.py", "three", 3)}
	b := []Finding{a[2], a[0], a[1]}
	AssignIDs(a)
	AssignIDs(b)
	x, y := idSet(a), idSet(b)
	for i := range x {
		if x[i] != y[i] || x[i] == "" {
			t.Fatalf("id sets differ: %v vs %v", x, y)
		}
	}
}

func TestIDIgnoresLineNumber(t *testing.T) {
	a := []Finding{base("a.py", "x", 10)}
	b := []Finding{base("a.py", "x", 11)}
	AssignIDs(a)
	AssignIDs(b)
	if a[0].ID != b[0].ID {
		t.Fatalf("%s != %s", a[0].ID, b[0].ID)
	}
}

func TestIDNormalizesPathAndCRLF(t *testing.T) {
	a := []Finding{base(`src\auth\jwt.py`, "alg = \"RS256\"\r", 1)}
	b := []Finding{base("src/auth/jwt.py", `alg = "RS256"`, 1)}
	AssignIDs(a)
	AssignIDs(b)
	if a[0].ID != b[0].ID {
		t.Fatalf("%s != %s", a[0].ID, b[0].ID)
	}
}

func TestIDDuplicatesSuffixed(t *testing.T) {
	fs := []Finding{base("a.py", "same", 30), base("a.py", "same", 10), base("a.py", "same", 20)}
	AssignIDs(fs)
	re := regexp.MustCompile(`^[0-9a-f]{16}$`)
	x := fs[1].ID // line 10
	if !re.MatchString(x) {
		t.Fatalf("bad bare id %q", x)
	}
	if fs[2].ID != x+"-2" || fs[0].ID != x+"-3" {
		t.Fatalf("got line10=%s line20=%s line30=%s", fs[1].ID, fs[2].ID, fs[0].ID)
	}
}

func TestRedact(t *testing.T) {
	pem := "k = '''-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----'''"
	if got := Redact(pem); !strings.Contains(got, "[REDACTED-KEY]") || strings.Contains(got, "MIIE") {
		t.Errorf("pem: %q", got)
	}
	b64 := "blob " + strings.Repeat("QUJD", 12) + " end"
	if got := Redact(b64); got != "blob [REDACTED] end" {
		t.Errorf("b64: %q", got)
	}
	if got := Redact(`password="hunter2"`); got != `password="[REDACTED]"` {
		t.Errorf("pw: %q", got)
	}
	if got := Redact("password=hunter2"); strings.Contains(got, "hunter2") {
		t.Errorf("pw unquoted: %q", got)
	}
	long := Redact(strings.Repeat("é ", 500))
	if utf8.RuneCountInString(long) > 200 {
		t.Errorf("too long: %d", utf8.RuneCountInString(long))
	}
	if got := Redact("bad \xff\xfe utf8"); !utf8.ValidString(got) {
		t.Errorf("invalid utf8 out: %q", got)
	}
	if Redact("RSA.generate(2048)") != "RSA.generate(2048)" {
		t.Error("plain text altered")
	}
}

func TestRedactSecretForms(t *testing.T) {
	cases := map[string]string{
		`"password": "hunter2"`: `"password": "[REDACTED]"`,
		`access_token=abc123`:   `access_token=[REDACTED]`,
		`client_secret = "zz"`:  `client_secret = "[REDACTED]"`,
		`DB_PASSWORD=foo`:       `DB_PASSWORD=[REDACTED]`,
		`password="hunter2`:     `password="[REDACTED]`,
		`password: 'hunter2'`:   `password: '[REDACTED]'`,
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidSkipReason(t *testing.T) {
	all := []SkipReason{"excluded-dir", "type-not-claimed", "unreadable", "needs-elevation", "encrypted",
		"too-large", "binary", "symlink", "malformed", "unreachable", "refused", "timeout",
		"not-detectable-v1", "not-testable-this-build", "match-limit"}
	if len(all) != 15 {
		t.Fatal("expected 15")
	}
	for _, r := range all {
		if !ValidSkipReason(r) {
			t.Errorf("%s should be valid", r)
		}
	}
	if ValidSkipReason("other") {
		t.Error("other should be invalid")
	}
}

func TestRedactBase64URLAndJWKMembers(t *testing.T) {
	url := "x " + strings.Repeat("ab-_Q9", 8) + " y"
	if got := Redact(url); got != "x [REDACTED] y" {
		t.Errorf("base64url: %q", got)
	}
	jwk := `{"kty":"oct","k":"c2hvcnQ","alg":"HS256"}`
	if got := Redact(jwk); strings.Contains(got, "c2hvcnQ") {
		t.Errorf("oct k leaked: %q", got)
	}
	rsa := `{"kty":"RSA","n":"AQAB","e":"AQAB","d":"ZGRk","p":"cHBw","q":"cXFx","dp":"ZHBk","dq":"ZHFk","qi":"cWlx"}`
	got := Redact(rsa)
	for _, s := range []string{"ZGRk", "cHBw", "cXFx", "ZHBk", "ZHFk", "cWlx"} {
		if strings.Contains(got, s) {
			t.Errorf("private member %s leaked: %q", s, got)
		}
	}
	if !strings.Contains(got, `"kty":"RSA"`) || !strings.Contains(got, `"n":"AQAB"`) {
		t.Errorf("public members altered: %q", got)
	}
	js := `const jwk = {kty: 'EC', d: 'c2VjcmV0', crv: 'P-256'}`
	if got := Redact(js); strings.Contains(got, "c2VjcmV0") {
		t.Errorf("js d leaked: %q", got)
	}
	if got := Redact(`{"id": "abc", "kid": "k1"}`); got != `{"id": "abc", "kid": "k1"}` {
		t.Errorf("id/kid altered: %q", got)
	}
}

func TestRedactUncappedKeepsLength(t *testing.T) {
	s := strings.Repeat("a b ", 200)
	if got := RedactUncapped(s); got != s {
		t.Errorf("uncapped changed plain text: %d runes", utf8.RuneCountInString(got))
	}
}

// TestIDFieldsDoNotRunTogether: fields are joined with NUL, so a separator
// character inside a field cannot make two different findings collide.
func TestIDFieldsDoNotRunTogether(t *testing.T) {
	a := base("a|code.x", "e", 1)
	a.Detector = "d"
	b := base("a", "e", 1)
	b.Detector = "code.x|d"
	fs := []Finding{a, b}
	AssignIDs(fs)
	if strings.TrimSuffix(fs[0].ID, "-2") == strings.TrimSuffix(fs[1].ID, "-2") {
		t.Fatalf("collision: %s %s", fs[0].ID, fs[1].ID)
	}
}

// TestIDDuplicatesTieBreakOnFingerprint: keys with matching evidence but
// different fingerprints get distinct base IDs, never ones set by input order.
func TestIDDuplicatesTieBreakOnFingerprint(t *testing.T) {
	mk := func(fp string) Finding {
		f := base("store:login", "ssh public key", 0)
		f.Attrs = map[string]string{"fingerprint": fp}
		return f
	}
	a := []Finding{mk("SHA256:c"), mk("SHA256:a"), mk("SHA256:b")}
	b := []Finding{mk("SHA256:b"), mk("SHA256:c"), mk("SHA256:a")}
	AssignIDs(a)
	AssignIDs(b)
	byFP := func(fs []Finding) map[string]string {
		m := map[string]string{}
		for _, f := range fs {
			m[f.Attrs["fingerprint"]] = f.ID
		}
		return m
	}
	ma, mb := byFP(a), byFP(b)
	for fp, id := range ma {
		if mb[fp] != id {
			t.Errorf("%s: %s vs %s", fp, id, mb[fp])
		}
	}
	for fp, id := range ma {
		if strings.Contains(id, "-") {
			t.Errorf("%s: distinct keys need no suffix, got %s", fp, id)
		}
	}
}

// TestIDKeyIdentityNotPosition: two same-type SSH keys in one file keep their
// IDs when a third key (whatever its fingerprint) is added above them.
func TestIDKeyIdentityNotPosition(t *testing.T) {
	mk := func(fp string, line int) Finding {
		f := base(".ssh/authorized_keys", "ssh-ed25519 [REDACTED]", line)
		f.Attrs = map[string]string{"fingerprint": fp}
		return f
	}
	before := []Finding{mk("SHA256:m", 1), mk("SHA256:z", 2)}
	after := []Finding{mk("SHA256:a", 1), mk("SHA256:m", 2), mk("SHA256:z", 3)}
	AssignIDs(before)
	AssignIDs(after)
	if before[0].ID != after[1].ID || before[1].ID != after[2].ID {
		t.Fatalf("IDs moved: before=%s,%s after=%s,%s", before[0].ID, before[1].ID, after[1].ID, after[2].ID)
	}
	plain := base("a.py", "x", 1)
	withEmpty := plain
	withEmpty.Attrs = map[string]string{"fingerprint": ""}
	fs := []Finding{plain, withEmpty}
	AssignIDs(fs[:1])
	AssignIDs(fs[1:])
	if fs[0].ID != fs[1].ID {
		t.Fatal("an empty fingerprint must not change the ID")
	}
}

// TestRedactOrphanPEMTail: a line holding only the end of a key (END armor,
// no BEGIN) loses everything up to and including the armor.
func TestRedactOrphanPEMTail(t *testing.T) {
	got := Redact(`  "Zm9vYmFyYmF6cXV4\n-----END RSA PRIVATE KEY-----" + rest`)
	if strings.Contains(got, "Zm9vYmFy") || !strings.Contains(got, "[REDACTED-KEY]") || !strings.Contains(got, "rest") {
		t.Fatalf("got %q", got)
	}
}

// TestIDSurvivesKeyRotation: a lone certificate or key whose key changes
// (a renewal) keeps its ID; only colliding findings use the fingerprint.
func TestIDSurvivesKeyRotation(t *testing.T) {
	mk := func(fp string) []Finding {
		f := base("api.example.com:443", "CN=api.example.com", 0)
		f.Attrs = map[string]string{"fingerprint": fp}
		return []Finding{f}
	}
	a, b := mk("SHA256:old"), mk("SHA256:new")
	AssignIDs(a)
	AssignIDs(b)
	if a[0].ID != b[0].ID {
		t.Fatalf("renewal changed ID: %s vs %s", a[0].ID, b[0].ID)
	}
}

// TestRedactMoreSecretForms: secret-like names, passphrases included, lose
// their values in every assignment syntax the scanned languages use.
func TestRedactMoreSecretForms(t *testing.T) {
	const v = "S3cr3tVal"
	for _, in := range []string{
		`password := "S3cr3tVal"`,
		`'password' => 'S3cr3tVal'`,
		`if password == "S3cr3tVal" {`,
		`if (token === 'S3cr3tVal')`,
		`DB_PASSWORD: str = "S3cr3tVal"`,
		`var apiKey: String = "S3cr3tVal"`,
		`passphrase = "S3cr3tVal"`,
		`RSA.generate(2048, passphrase: 'S3cr3tVal')`,
		`pass_phrase=S3cr3tVal`,
		`password = b"S3cr3tVal"`,
		`token := []byte("S3cr3tVal")`,
		`secret = Buffer.from('S3cr3tVal')`,
		"token = `S3cr3tVal`",
		`password = my S3cr3tVal words`,
		`$password = "S3cr3tVal";`,
	} {
		if got := Redact(in); strings.Contains(got, v) {
			t.Errorf("Redact(%q) = %q keeps the secret", in, got)
		}
	}
	// Code around the secret survives.
	if got := Redact(`RSA.generate(2048, passphrase: 'x')`); !strings.HasPrefix(got, "RSA.generate(2048, passphrase:") {
		t.Errorf("over-redacted: %q", got)
	}
}

// TestRedactNeutralizesControls: evidence is one printable line. Control
// characters, line breaks and invisible format characters are shown as
// escapes, so a remote certificate cannot add rows or terminal sequences.
func TestRedactNeutralizesControls(t *testing.T) {
	got := Redact("CN=a\x1b[31m\r\nFAKE ROW\t\u202e\u0085\x7f\u2028\u200b end")
	for _, r := range got {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '\u2028' || r == '\u202e' || r == '\u200b' {
			t.Fatalf("control %U survives in %q", r, got)
		}
	}
	if !strings.Contains(got, `\x1b[31m`) || !strings.Contains(got, `\u202e`) || !strings.HasSuffix(got, " end") {
		t.Errorf("got %q", got)
	}
	if Redact("Grüße, 日本 ✓") != "Grüße, 日本 ✓" {
		t.Error("printable non-ASCII must survive")
	}
}
