package finding

import (
	"regexp"
	"strings"
)

const maxEvidenceRunes = 200

var (
	pemRe    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
	secretRe = regexp.MustCompile(`(?i)([A-Za-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|token)[A-Za-z0-9_]*)(["']?\s*[:=]\s*)("[^"\n]*"?|'[^'\n]*'?|[^\s"',;]+)`)
	b64Re    = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
)

// Redact removes key material and secrets from evidence text and truncates it
// to 200 runes. It is deterministic and safe on arbitrary input.
func Redact(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = pemRe.ReplaceAllString(s, "[REDACTED-KEY]")
	s = secretRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := secretRe.FindStringSubmatch(m)
		val := sm[3]
		if q := val[0]; q == '"' || q == '\'' {
			closing := ""
			if len(val) >= 2 && val[len(val)-1] == q {
				closing = string(q)
			}
			return sm[1] + sm[2] + string(q) + "[REDACTED]" + closing
		}
		return sm[1] + sm[2] + "[REDACTED]"
	})
	s = b64Re.ReplaceAllString(s, "[REDACTED]")
	if r := []rune(s); len(r) > maxEvidenceRunes {
		s = string(r[:maxEvidenceRunes])
	}
	return s
}
