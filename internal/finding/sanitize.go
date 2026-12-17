package finding

// Caps for free-form captures; nothing real is near these.
const (
	maxCurveRunes  = 64
	maxAttrRunes   = 512
	maxDetailRunes = 512
)

// SanitizeScan neutralizes every attacker-controlled string field of a scan
// in place: finding paths, curves, free-form attrs and evidence, and skip
// paths and details. Scanned files, file names and remote peers choose this
// text; each must be one line of visible text when it leaves the scanner,
// with no C0/C1 controls, DEL, U+2028/U+2029 or Unicode format characters,
// and free-form captures are rune-capped. Finding IDs are computed over the
// sanitized values, so a scanned tree with hostile names yields the same IDs
// on every run (and ordinary trees keep the IDs they always had, because
// sanitizing clean text is the identity).
//
// It is idempotent: escapes are written as \xNN / \uNNNN text, which holds no
// control characters, so sanitizing twice changes nothing.
func SanitizeScan(s *Scan) {
	for i := range s.Findings {
		sanitizeFinding(&s.Findings[i])
	}
	for i := range s.Coverage.Skipped {
		sk := &s.Coverage.Skipped[i]
		sk.Path = Sanitize(sk.Path)
		sk.Detail = SanitizeCapped(sk.Detail, maxDetailRunes)
	}
}

// sanitizeFinding sanitizes one finding's attacker-controlled fields in
// place. Detector, Algorithm, Use and Control come from the scanner's own
// closed sets and are not touched.
func sanitizeFinding(f *Finding) {
	f.Path = Sanitize(f.Path)
	f.Evidence = Sanitize(f.Evidence)
	f.Curve = SanitizeCapped(f.Curve, maxCurveRunes)
	if f.Attrs != nil {
		for k, v := range f.Attrs {
			f.Attrs[k] = SanitizeCapped(v, maxAttrRunes)
		}
	}
}
