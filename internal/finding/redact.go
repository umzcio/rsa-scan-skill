package finding

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

const maxEvidenceRunes = 200

// byteElem is one numeric byte value with an optional cast, wrapper call,
// sign and type suffix.
const byteElem = `(?:\(\s*[A-Za-z_][\w.]*\s*\)\s*|\b[A-Za-z_]\w*\(\s*)?-?\b(?:0[xX][0-9a-fA-F]{1,2}|0[bB][01]{1,8}|0[oO][0-7]{1,3}|[0-9]{1,3})(?:_?[uUiI]8|[uUlL]{1,2})?\b\s*\)?`

var (
	pemRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
	// pemTailRe catches the end of a key whose BEGIN armor is on an earlier
	// line: everything from the line start through the END armor goes.
	pemTailRe = regexp.MustCompile(`(?m)^.*-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// secretRe matches a secret-like name, its assignment or comparison
	// (":", "=", ":=", "=>", "==", "===", "!=", or a type annotation such as
	// ": str ="), an optional wrapper call or string prefix ([]byte(, b"…"),
	// and the value: quoted, or unquoted up to the next delimiter.
	secretRe = regexp.MustCompile(`(?i)([A-Za-z0-9_]*(?:password|passwd|passphrase|pass_phrase|pwd|secret|api[_-]?key|token)[A-Za-z0-9_]*)` +
		"([\"'`]?\\s*(?::\\s*[A-Za-z_][\\w.\\[\\]<>]*\\s*=|:=|=>|===?|!==?|:|=)\\s*)" +
		`((?:\[\]\w+\(|[A-Za-z_][\w.]*\()?\s*)` +
		"([bBrRuUfF]{0,2}\"[^\"\\n]*\"?|[bBrRuUfF]{0,2}'[^'\\n]*'?|`[^`\\n]*`?|[^\\s\"'`,;)#]+(?:[ \\t]+[^\\s\"'`,;)#=]+)*)")
	// jwkRe matches the private members of a JSON Web Key (RFC 7518 §6.2.2,
	// §6.3.2, §6.4.1), quoted or as bare JavaScript object keys.
	jwkRe = regexp.MustCompile(`(["']?\b(?:d|p|q|dp|dq|qi|k)["']?\s*:\s*)("[^"\n]*"?|'[^'\n]*'?)`)
	// byteRunRe matches eight or more numeric byte values in a row: a raw key
	// written as an array ([0x1f, 0x8b, …], {31, 139, …}, (byte)0x1f, 12u8,
	// UInt8(12)) in decimal, hex, octal or binary. A key size such as 2048
	// is not a byte value and stays.
	byteRunRe = regexp.MustCompile(`(?:` + byteElem + `(?:\s*[,;:]\s*|\s+)){7,}` + byteElem)
	// hexPairsRe matches sixteen or more bare hex byte pairs (de ad be ef).
	hexPairsRe = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}[ :,-]){15,}[0-9a-fA-F]{2}\b`)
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

// maxSanitizedRunes caps free-form captures such as a Terraform curve value
// or a skip detail, which no detector pattern bounds.
const maxSanitizedRunes = 512

// Sanitize makes one attacker-controlled string safe to emit: one line of
// visible text (see EscapeControls), printable non-ASCII kept, and runes
// capped. Every string field of a finding, skip or scan that scanned files,
// file names or remote peers control is sanitized before it is serialized,
// not only evidence, which redaction already covers.
func Sanitize(s string) string {
	return SanitizeCapped(s, maxSanitizedRunes)
}

// SanitizeCapped is Sanitize with an explicit rune cap; cap <= 0 means no cap.
func SanitizeCapped(s string, cap int) string {
	s = EscapeControls(s)
	if cap > 0 {
		if r := []rune(s); len(r) > cap {
			s = string(r[:cap])
		}
	}
	return s
}

// EscapeOneLine is EscapeControls for text that is already redacted and
// bounded; it only guarantees the one-line property.
func EscapeOneLine(s string) string {
	return EscapeControls(s)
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
		return sm[1] + sm[2] + sm[3] + redactValue(sm[4])
	})
	s = jwkRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := jwkRe.FindStringSubmatch(m)
		return sm[1] + redactValue(sm[2])
	})
	s = b64Re.ReplaceAllString(s, "[REDACTED]")
	s = byteRunRe.ReplaceAllString(s, "[REDACTED]")
	s = hexPairsRe.ReplaceAllString(s, "[REDACTED]")
	return EscapeControls(s)
}

// SecretValues returns the values that name-based redaction removes from s
// (the "x" of password = "x"), without their quotes. Values under four bytes
// are left out: replacing them elsewhere in a line would shred it.
func SecretValues(s string) []string {
	var out []string
	for _, m := range secretRe.FindAllStringSubmatch(s, -1) {
		v := m[4]
		if i := strings.IndexAny(v, "\"'`"); i >= 0 && i <= 2 {
			v = strings.TrimRight(v[i+1:], "\"'`")
		}
		if len(v) >= 4 {
			out = append(out, v)
		}
	}
	return out
}

// EscapeControls makes s one line of visible text: a tab becomes a space, a
// carriage return is dropped (as finding IDs ignore it), and other control
// characters (C0, DEL, C1), line and paragraph separators
// and invisible format characters (bidi overrides, zero-width marks) become
// \xNN or \uNNNN escapes. Scanned files and remote servers choose some of
// this text; it must not add lines to a listing or reach a terminal as an
// escape sequence.
func EscapeControls(s string) string {
	if !strings.ContainsFunc(s, needsEscape) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case r == '\r':
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		case needsEscape(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func needsEscape(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
		r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r)
}

// redactValue replaces a value, keeping its quotes (and a b"" style string
// prefix) when it has them.
func redactValue(val string) string {
	if i := strings.IndexAny(val, "\"'`"); i > 0 && i <= 2 {
		return val[:i] + redactValue(val[i:])
	}
	if q := val[0]; q == '"' || q == '\'' || q == '`' {
		closing := ""
		if len(val) >= 2 && val[len(val)-1] == q {
			closing = string(q)
		}
		return string(q) + "[REDACTED]" + closing
	}
	return "[REDACTED]"
}
