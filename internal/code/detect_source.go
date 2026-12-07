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
	contextBefore  = 200 // bytes searched for key size / curve around a match
	contextAfter   = 600
)

var (
	keySizeRe = regexp.MustCompile(`(?:^|[^0-9])(1024|2048|3072|4096|8192)(?:[^0-9]|$)`)
	pqParamRe = regexp.MustCompile(`[0-9]+$`)
	curveRes  = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"P-256", regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nistp256|p-?256|secp256r1|prime256v1)(?:[^0-9]|$)`)},
		{"P-384", regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nistp384|p-?384|secp384r1)(?:[^0-9]|$)`)},
		{"P-521", regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:nistp521|p-?521|secp521r1)(?:[^0-9]|$)`)},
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
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		out = append(out, detectLine(f, line, lineNo, pats)...)
	}
	return out
}

func detectLine(f File, line []byte, lineNo int, pats []int) []finding.Finding {
	var hits []hit
	for _, pi := range pats {
		if loc := SourcePatterns[pi].Re.FindIndex(line); loc != nil {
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
		out = append(out, build(f, line, lineNo, h))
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

func build(f File, line []byte, lineNo int, h hit) finding.Finding {
	p := SourcePatterns[h.pat]
	ctx := line[max(0, h.start-contextBefore):min(len(line), h.start+contextAfter)]
	fd := finding.Finding{
		Surface:   finding.Surface("code"),
		Path:      f.Rel,
		Line:      lineNo,
		Algorithm: p.Algorithm,
		Curve:     p.Curve,
		Use:       p.Use,
		Control:   finding.Control("you"),
		Detector:  p.ID,
		Evidence:  finding.Redact(evidence(line, h)),
	}
	switch p.Algorithm {
	case "RSA", "DH", "DSA":
		if m := keySizeRe.FindSubmatch(ctx); m != nil {
			fd.KeySize, _ = strconv.Atoi(string(m[1]))
		}
	case "ECDSA", "ECDH":
		if fd.Curve == "" {
			for _, c := range curveRes {
				if c.re.Match(ctx) {
					fd.Curve = c.name
					break
				}
			}
		}
	case "ML-KEM", "ML-DSA":
		if m := pqParamRe.Find(line[h.start:h.end]); m != nil {
			if n, _ := strconv.Atoi(string(m)); pqParams[p.Algorithm][n] {
				fd.KeySize = n
			}
		}
	}
	return fd
}

// evidence returns the trimmed line, or a bounded window around the match when
// the line is long.
func evidence(line []byte, h hit) string {
	if len(line) > 2*maxEvidenceBytes {
		line = line[max(0, h.start-evidenceBefore):min(len(line), h.start+evidenceAfter)]
	}
	return strings.TrimSpace(string(line))
}

const maxEvidenceBytes = 200
