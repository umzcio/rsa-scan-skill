package code

import "strings"

// maskLiterals replaces the contents of every quoted string literal in line
// that does not overlap [keepStart, keepEnd), the detector's match, with
// [REDACTED]. A positional passphrase or signing secret on the same line as
// a crypto call (RSA.new(pem, 'secret'), jwt.sign(p, "secret", ...)) has no
// name for the secret patterns to catch; the literal the detector matched
// ("rsa", "RS256") stays. It returns the masked line and the match's new
// offsets in it.
func maskLiterals(line string, keepStart, keepEnd int) (string, int, int) {
	var b strings.Builder
	newStart, newEnd := keepStart, keepEnd
	last := 0
	for i := 0; i < len(line); i++ {
		q := line[i]
		if q != '"' && q != '\'' && q != '`' {
			continue
		}
		j := i + 1
		for j < len(line) && line[j] != q {
			if line[j] == '\\' {
				j++
			}
			j++
		}
		end := min(j+1, len(line)) // past the closing quote, if any
		inner := line[i+1 : min(j, len(line))]
		if inner != "" && (end <= keepStart || i >= keepEnd) {
			b.WriteString(line[last : i+1])
			b.WriteString("[REDACTED]")
			if j < len(line) {
				b.WriteByte(q)
			}
			shift := len("[REDACTED]") - len(inner)
			if end <= keepStart {
				newStart += shift
				newEnd += shift
			}
			last = end
		}
		i = end - 1
	}
	b.WriteString(line[last:])
	return b.String(), newStart, newEnd
}
