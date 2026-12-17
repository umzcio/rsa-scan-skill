package report

import "rsascan/internal/finding"

// sanitizeAddedFinding applies the scanner's one-line, capped treatment to a
// finding the reviewer added, in place. sanitizeFinding is unexported in the
// finding package; the cap constants are what the report needs to keep the
// fields consistent with SanitizeScan.
func sanitizeAddedFinding(f *finding.Finding) {
	s := finding.Scan{Findings: []finding.Finding{*f}}
	finding.SanitizeScan(&s)
	*f = s.Findings[0]
}
