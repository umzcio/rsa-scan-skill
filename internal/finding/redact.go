package finding

import (
	"regexp"
	"strings"
)

const maxEvidenceRunes = 200

var (
	pemRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
	// pemTailRe catches the end of a key whose BEGIN armor is on an earlier
	// line: everything from the line start through the END armor goes.
	pemTailRe = regexp.MustCompile(`(?m)^.*-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	secretRe  = regexp.MustCompile(`(?i)([A-Za-z0-9_]*(?:password|passwd|pwd|secret|api[_-]?key|token)[A-Za-z0-9_]*)(["']?\s*[:=]\s*)("[^"\n]*"?|'[^'\n]*'?|[^\s"',;]+)`)
	// jwkRe matches the private members of a JSON Web Key (RFC 7518 §6.2.2,
	// §6.3.2, §6.4.1), quoted or as bare JavaScript object keys.
	jwkRe = regexp.MustCompile(`(["']?\b(?:d|p|q|dp|dq|qi|k)["']?\s*:\s*)("[^"\n]*"?|'[^'\n]*'?)`)
	// b64Re covers standard and URL-safe base64 (JWK members use the latter).
	b64Re = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)
)

// Redact removes key material and secrets from evidence text and truncates it
// to 200 runes. It is deterministic and safe on arbitrary input.
func Redact(s string) string {
	s = RedactUncapped(s)
	if r := []rune(s); len(r) > maxEvidenceRunes {
		s = string(r[:maxEvidenceRunes])
	}
	return s
}

// RedactUncapped is Redact without the length cap. Callers that cut a window
// out of a long line redact the whole line with it first and cut afterwards,
// so a window can never begin inside a key whose armor it cut off.
func RedactUncapped(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = pemRe.ReplaceAllString(s, "[REDACTED-KEY]")
	s = pemTailRe.ReplaceAllString(s, "[REDACTED-KEY]")
	s = secretRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := secretRe.FindStringSubmatch(m)
		return sm[1] + sm[2] + redactValue(sm[3])
	})
	s = jwkRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := jwkRe.FindStringSubmatch(m)
		return sm[1] + redactValue(sm[2])
	})
	return b64Re.ReplaceAllString(s, "[REDACTED]")
}

// redactValue replaces a value, keeping its quotes when it has them.
func redactValue(val string) string {
	if q := val[0]; q == '"' || q == '\'' {
		closing := ""
		if len(val) >= 2 && val[len(val)-1] == q {
			closing = string(q)
		}
		return string(q) + "[REDACTED]" + closing
	}
	return "[REDACTED]"
}
