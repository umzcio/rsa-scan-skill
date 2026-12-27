package code

import (
	"regexp"
	"strings"
)

// Languages where a single quote opens a character literal, not a string, so
// anything longer between two of them is not a literal at all (a Rust
// lifetime, a C++ digit separator, an apostrophe in a comment).
var charLiteralLangs = map[string]bool{
	"go": true, "java": true, "kotlin": true, "c": true, "cpp": true,
	"csharp": true, "rust": true, "swift": true,
}

const (
	maxCharLiteral = 10 // bytes between the quotes of '\u{10FFFF}'
	maxKeptLiteral = 48 // bytes of an algorithm name such as RSA/ECB/OAEPWithSHA-256AndMGF1Padding
)

// algLiteralRe is the shape of a literal that names an algorithm.
var algLiteralRe = regexp.MustCompile(`^[A-Za-z0-9 _.+:/-]*$`)

// maskLiterals replaces the contents of quoted string literals in line with
// [REDACTED]. A positional passphrase or signing secret on the same line as a
// crypto call (RSA.new(pem, 'secret'), jwt.sign(p, "secret", ...)) has no
// name for the secret patterns to catch, so no literal stays readable except
// those the detector itself matched: a literal opening inside bytes
// [keepFrom, keepAt] of line whose content matches keep (nil: the shape of an
// algorithm name), such as "rsa" or "RS256". keepAt < 0 keeps none.
//
// It returns the masked line and where byte at of line now is. ok is false
// when the line's string boundaries cannot be trusted (an unterminated
// literal, triple quotes, a raw string that may end in a backslash or hold
// quotes, something too long to be a character literal): callers then show
// none of the line.
func maskLiterals(line, lang string, keepFrom, keepAt int, keep *regexp.Regexp, at int) (masked string, newAt int, ok bool) {
	if strings.Contains(line, `"""`) || strings.Contains(line, "'''") {
		return "", 0, false
	}
	if keep == nil {
		keep = algLiteralRe
	}
	var b strings.Builder
	newAt = at
	last := 0
	for i := 0; i < len(line); i++ {
		q := line[i]
		if q != '"' && q != '\'' && q != '`' {
			continue
		}
		prefix := rawPrefix(line, i)
		if strings.ContainsAny(prefix, "#R") {
			return "", 0, false // r#"…"#, R"(…)": may hold bare quotes
		}
		raw := q == '`' || prefix != ""
		j := i + 1
		for j < len(line) && line[j] != q {
			if line[j] == '\\' {
				if raw {
					// Raw strings have no escapes: this may or may not hide
					// the closing quote, depending on the language.
					return "", 0, false
				}
				j++
			}
			j++
		}
		if j >= len(line) {
			return "", 0, false // unterminated
		}
		inner := line[i+1 : j]
		if q == '\'' && charLiteralLangs[lang] && (len(inner) > maxCharLiteral || strings.ContainsAny(inner, "\"`")) {
			return "", 0, false
		}
		kept := keepAt >= 0 && i >= keepFrom && i <= keepAt && len(inner) <= maxKeptLiteral && keep.MatchString(inner)
		if inner != "" && !kept {
			b.WriteString(line[last : i+1])
			b.WriteString("[REDACTED]")
			switch {
			case at > j:
				newAt += len("[REDACTED]") - len(inner)
			case at > i:
				newAt += i + 1 - at // inside the masked literal: its start
			}
			last = j
		}
		i = j
	}
	b.WriteString(line[last:])
	return b.String(), newAt, true
}

// rawPrefix returns the raw or verbatim string prefix before the quote at
// line[i] (r"…", br"…", @"…", $@"…", r#"…"#, R"(…)"), or "" when it has none.
func rawPrefix(line string, i int) string {
	k := i
	for k > 0 && i-k < 3 && strings.IndexByte("rRbBuUfF$@#", line[k-1]) >= 0 {
		k--
	}
	prefix := line[k:i]
	if !strings.ContainsAny(prefix, "rR@#") {
		return ""
	}
	if k > 0 && isWordByte(line[k-1]) && !strings.ContainsAny(prefix, "@#") {
		return "" // the tail of an identifier, not a prefix
	}
	return prefix
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

var (
	terseHeadRe = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:(?:\.|::|->)[A-Za-z_$][\w$]*)*`)
	terseTailRe = regexp.MustCompile(`[A-Za-z0-9_-]{1,32}$`)
)

// terse is the evidence for a line that cannot be shown: the call the match
// starts with and, when the match ends on the line, the token it ends with
// (generateKey … ECDSA). match is the detector's match text on the line.
func terse(match string, endsOnLine bool) string {
	head := terseHeadRe.FindString(match)
	if !endsOnLine || len(head) == len(match) {
		return head
	}
	tail := terseTailRe.FindString(match[len(head):])
	if tail == "" || head == "" {
		return head + tail
	}
	return head + " … " + tail
}
