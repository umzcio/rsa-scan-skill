package code

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"rsascan/internal/finding"
)

const (
	evidenceBefore = 60  // bytes of context before a match on a long line
	evidenceAfter  = 140 // bytes from match start on a long line
	contextAfter   = 600 // bytes after a match searched for key size / curve
	lookAheadLines = 3   // following lines a match may reach into
)

var (
	keySizeRe = regexp.MustCompile(`(?:^|[^0-9])(1024|2048|3072|4096|8192)(?:[^0-9]|$)`)
	pqParamRe = regexp.MustCompile(`[0-9]+$`)
	pqNamedRe = map[string]*regexp.Regexp{
		"ML-KEM": regexp.MustCompile(`(?i)ml[-_]?kem[-_]?(512|768|1024)`),
		"ML-DSA": regexp.MustCompile(`(?i)ml[-_]?dsa[-_]?(44|65|87)`),
	}
	sizeSetterRe  = regexp.MustCompile(`(?:\binitialize|keygen_bits|keysize|key_size)\s*\(`)
	curveSetterRe = regexp.MustCompile(`(?:\binitialize|ECGenParameterSpec|paramgen_curve_nid|curve_name)\s*\(?`)
	curveRes      = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"P-256", regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nistp256|curvep256|p-?256|secp256r1|prime256v1)(?:[^0-9]|$)`)},
		{"P-384", regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nistp384|curvep384|p-?384|secp384r1)(?:[^0-9]|$)`)},
		{"P-521", regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nistp521|curvep521|p-?521|secp521r1)(?:[^0-9]|$)`)},
		{"secp256k1", regexp.MustCompile(`(?i)secp256k1`)},
	}
	pqParams = map[string]map[int]bool{
		"ML-KEM": {512: true, 768: true, 1024: true},
		"ML-DSA": {44: true, 65: true, 87: true},
	}
)

type hit struct {
	pat        int
	start, end int
}

// DetectSource finds quantum-vulnerable cryptography (and ML-KEM/ML-DSA use)
// in one source file. It returns nil for files that are not source kinds.
// Matches inside comments are reported; review decides whether they count.
// IDs are not assigned.
func DetectSource(f File) []finding.Finding {
	lang, ok := strings.CutPrefix(string(f.Kind), "source:")
	if !ok {
		return nil
	}
	pats := patternsByLang[lang]
	if len(pats) == 0 {
		return nil
	}
	var out []finding.Finding
	data := f.Data
	for lineNo := 1; len(data) > 0; lineNo++ {
		eol := bytes.IndexByte(data, '\n')
		next := len(data)
		if eol >= 0 {
			next = eol + 1
		} else {
			eol = len(data)
		}
		line := bytes.TrimSuffix(data[:eol], []byte{'\r'})
		// chunk is the line plus a few following lines (no copy), so a call
		// whose arguments sit on later lines can still be recognized.
		end := next
		for k := 0; k < lookAheadLines && end < len(data); k++ {
			if i := bytes.IndexByte(data[end:], '\n'); i >= 0 {
				end += i + 1
			} else {
				end = len(data)
			}
		}
		out = append(out, detectLine(f, line, data[:end], lineNo, pats, lang)...)
		data = data[next:]
	}
	return out
}

func detectLine(f File, line, chunk []byte, lineNo int, pats []int, lang string) []finding.Finding {
	var hits []hit
	for _, pi := range pats {
		if loc := SourcePatterns[pi].Re.FindIndex(chunk); loc != nil && loc[0] < len(line) {
			// A detector may match across the look-ahead lines in chunk (a
			// \s* that runs over a newline), so loc[1] can be past len(line).
			// Hits keep chunk offsets: superseded and build compare and slice
			// chunk. Only evidence indexes the line, and it clamps there.
			hits = append(hits, hit{pi, loc[0], loc[1]})
		}
	}
	if len(hits) == 0 {
		return nil
	}
	var out []finding.Finding
	for i, h := range hits {
		if superseded(hits, i) {
			continue
		}
		out = append(out, build(f, line, chunk, lineNo, h, pats, lang))
	}
	return out
}

// superseded reports whether another hit on the line is more specific than
// hits[i]: one that covers its span with a longer match, or one for the same
// algorithm that is longer (ties go to the earlier pattern).
func superseded(hits []hit, i int) bool {
	h := hits[i]
	for j, o := range hits {
		if j == i {
			continue
		}
		longer := o.end-o.start > h.end-h.start || (o.end-o.start == h.end-h.start && j < i)
		if !longer {
			continue
		}
		if o.start <= h.start && o.end >= h.end {
			return true
		}
		if SourcePatterns[o.pat].Algorithm == SourcePatterns[h.pat].Algorithm {
			return true
		}
	}
	return false
}

func build(f File, line, chunk []byte, lineNo int, h hit, pats []int, lang string) finding.Finding {
	p := SourcePatterns[h.pat]
	fd := finding.Finding{
		Surface:   finding.Surface("code"),
		Path:      f.Rel,
		Line:      lineNo,
		Algorithm: p.Algorithm,
		Curve:     p.Curve,
		Use:       p.Use,
		Control:   finding.Control("you"),
		Detector:  p.ID,
		Evidence:  evidence(line, h, lang),
	}
	if p.Attrs != nil {
		fd.Attrs = make(map[string]string, len(p.Attrs))
		for k, v := range p.Attrs {
			fd.Attrs[k] = v
		}
	}
	switch p.Algorithm {
	case "RSA", "DH", "DSA":
		ctx := callContext(chunk, h.start, true)
		if m := keySizeRe.FindSubmatch(ctx); m != nil {
			fd.KeySize, _ = strconv.Atoi(string(m[1]))
		} else if m := keySizeRe.FindSubmatch(laterSetter(chunk, h.start+len(ctx), pats, sizeSetterRe)); m != nil {
			fd.KeySize, _ = strconv.Atoi(string(m[1]))
		}
	case "ECDSA", "ECDH":
		if fd.Curve == "" {
			ctx := callContext(chunk, h.start, false)
			if c := curveIn(ctx); c != "" {
				fd.Curve = c
			} else {
				fd.Curve = curveIn(laterSetter(chunk, h.start+len(ctx), pats, curveSetterRe))
			}
		}
	case "ML-KEM", "ML-DSA":
		if m := pqParamRe.Find(chunk[h.start:h.end]); m != nil {
			if n, _ := strconv.Atoi(string(m)); pqParams[p.Algorithm][n] {
				fd.KeySize = n
			}
		}
		if fd.KeySize == 0 {
			rest := line[h.start:min(len(line), h.start+200)]
			if m := pqNamedRe[p.Algorithm].FindSubmatch(rest); m != nil {
				fd.KeySize, _ = strconv.Atoi(string(m[1]))
			}
		}
	}
	return fd
}

func curveIn(b []byte) string {
	for _, c := range curveRes {
		if c.re.Match(b) {
			return c.name
		}
	}
	return ""
}

// laterSetter handles the two-statement idiom (generator created on one
// statement, size or curve set on a following one). It searches the text after
// from, up to the next detector match, for a call matching setter and returns
// that call's own text. It returns nil when there is none.
func laterSetter(chunk []byte, from int, pats []int, setter *regexp.Regexp) []byte {
	if from >= len(chunk) {
		return nil
	}
	region := chunk[from:]
	for _, pi := range pats {
		if loc := SourcePatterns[pi].Re.FindIndex(region); loc != nil {
			region = region[:loc[0]]
		}
	}
	loc := setter.FindIndex(region)
	if loc == nil {
		return nil
	}
	return callContext(region, loc[0], true)
}

// callContext returns the text from start up to the end of the call or
// statement the match belongs to: the first unmatched closing bracket, a
// newline outside any brackets, or (when stopAtSemi) a semicolon outside any
// brackets, capped at contextAfter bytes. It ignores everything before start.
func callContext(chunk []byte, start int, stopAtSemi bool) []byte {
	limit := min(len(chunk), start+contextAfter)
	depth := 0
	for i := start; i < limit; i++ {
		switch chunk[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return chunk[start:i]
			}
		case ';':
			if stopAtSemi && depth == 0 {
				return chunk[start:i]
			}
		case '\n':
			if depth == 0 {
				return chunk[start:i]
			}
		}
	}
	return chunk[start:limit]
}

// evidence returns the redacted, trimmed line, or a bounded window around the
// match when the line is long. String literals other than the algorithm name
// the detector matched are masked first (see maskLiterals); a line whose
// string boundaries cannot be trusted, or a detector for a key type that is
// also loaded from existing bytes, gives only the matched call and token.
// The whole line is redacted before the window is cut, so the window cannot
// start inside a key block whose armor (and so whose redaction) would fall
// outside it.
func evidence(line []byte, h hit, lang string) string {
	p := SourcePatterns[h.pat]
	l := string(line)
	// h holds chunk offsets: a match may run into the look-ahead lines.
	endsOnLine := h.end <= len(l)
	start, end := min(h.start, len(l)), min(h.end, len(l))
	short := func() string {
		s := terse(l[start:end], endsOnLine)
		if s == "" {
			s = p.Algorithm
		}
		return finding.Redact(s)
	}
	if p.TokenOnly {
		return short()
	}
	keepFrom, keepAt, keep := start, -1, (*regexp.Regexp)(nil)
	if endsOnLine {
		keepAt = end - 1
	}
	if p.Wide {
		keep = wideLiteralRe
	}
	masked, at, ok := maskLiterals(l, lang, keepFrom, keepAt, keep, start)
	if !ok {
		return short()
	}
	s := finding.RedactUncapped(masked)
	if len(s) > 2*maxEvidenceBytes {
		// The match start, moved by what redaction changed before it.
		at = len(finding.RedactUncapped(masked[:min(at, len(masked))]))
		at = min(at, len(s))
		s = s[max(0, at-evidenceBefore):min(len(s), at+evidenceAfter)]
		s = strings.ToValidUTF8(s, "")
	}
	// Masking can remove the punctuation name-based redaction relies on, so
	// what redaction alone would have removed from the line is removed too.
	for _, v := range finding.SecretValues(l) {
		s = strings.ReplaceAll(s, v, "[REDACTED]")
	}
	return finding.Redact(strings.TrimSpace(s))
}

const maxEvidenceBytes = 200
