package code

import (
	"strings"
	"testing"
)

func TestMaskLiterals(t *testing.T) {
	cases := []struct {
		lang, line, keep, want string
	}{
		{"javascript", `a('x', "rsa", 'p\'w')`, `"rsa"`, `a('[REDACTED]', "rsa", '[REDACTED]')`},
		{"javascript", `f("") + g(rsa)`, `rsa`, `f("") + g(rsa)`},
		{"javascript", "k = `s` + RSA", "RSA", "k = `[REDACTED]` + RSA"},
		{"java", `Signature.getInstance("SHA256withECDSAinP1363Format", "pw")`, `Signature.getInstance("SHA256withECDSA`, `Signature.getInstance("SHA256withECDSAinP1363Format", "[REDACTED]")`},
		{"cpp", `int n = 1'000'000; f("pw", RSA)`, `RSA`, `int n = 1'[REDACTED]'000; f("[REDACTED]", RSA)`},
	}
	for _, c := range cases {
		ks := strings.Index(c.line, c.keep)
		got, at, ok := maskLiterals(c.line, c.lang, ks, ks+len(c.keep)-1, nil, ks)
		if !ok || got != c.want {
			t.Errorf("maskLiterals(%q) = %q, %v, want %q", c.line, got, ok, c.want)
		}
		if ok && !strings.HasPrefix(got[at:], c.keep[:3]) {
			t.Errorf("%q: match start moved to %q", c.line, got[at:])
		}
	}
}

// Lines whose string boundaries cannot be trusted are not shown at all.
func TestMaskLiteralsFailsClosed(t *testing.T) {
	for lang, line := range map[string]string{
		"javascript": `RSA.new(pem, 'unterminated`,
		"rust":       `fn f(x: &'static str) { Rsa::generate("MARKER") }`,
		"csharp":     `var d = @"C:\keys\"; RSA.Create("MARKER");`,
		"go":         "p := `C:\\keys\\`; rsa.GenerateKey(r, 2048) // `MARKER`",
		"python":     `x = """{"password": "MARKER"}"""; rsa.generate_private_key()`,
		"kotlin":     `val s = """MARKER"""; KeyPairGenerator.getInstance("RSA")`,
		"cpp":        `int n = 1'000; RSA_generate_key("MARKER");`,
		"c":          `RSA_generate_key(); /* don't share "MARKER" */`,
		"php":        `$x = r#"a "MARKER" b"#;`,
	} {
		if got, _, ok := maskLiterals(line, lang, 0, -1, nil, 0); ok && strings.Contains(got, "MARKER") {
			t.Errorf("%s: %q -> %q", lang, line, got)
		}
	}
}
