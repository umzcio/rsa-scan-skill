package code

import (
	"strings"
	"testing"
)

func TestMaskLiterals(t *testing.T) {
	cases := []struct {
		line, keep, want string
	}{
		{`a('x', "rsa", 'p\'w')`, `"rsa"`, `a('[REDACTED]', "rsa", '[REDACTED]')`},
		{`f("") + g(rsa)`, `rsa`, `f("") + g(rsa)`},
		{"k = `s` + RSA", "RSA", "k = `[REDACTED]` + RSA"},
		{`RSA.new(pem, 'unterminated`, `RSA`, `RSA.new(pem, '[REDACTED]`},
	}
	for _, c := range cases {
		ks := strings.Index(c.line, c.keep)
		got, s, e := maskLiterals(c.line, ks, ks+len(c.keep))
		if got != c.want {
			t.Errorf("maskLiterals(%q) = %q, want %q", c.line, got, c.want)
		}
		if got[s:e] != c.keep {
			t.Errorf("%q: match moved to %q", c.line, got[s:e])
		}
	}
}
