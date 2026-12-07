package code

import "rsascan/internal/finding"

// Scan walks root (a directory or one file), runs every code-surface detector
// over the files it reads, and returns the findings with stable IDs together
// with coverage. Walk's skips are joined by skips the detectors add (an
// unparsed PKCS#12 file, a malformed key file).
func Scan(root string, opt Options) ([]finding.Finding, finding.Coverage) {
	out := []finding.Finding{}
	var extra []finding.Skip
	cov := Walk(root, opt, func(f File) {
		out = append(out, DetectSource(f)...)
		out = append(out, DetectConfig(f)...)
		out = append(out, DetectDeps(f)...)
		keys, skips := DetectKeys(f)
		out = append(out, keys...)
		extra = append(extra, skips...)
	})
	cov.Skipped = append(cov.Skipped, extra...)
	finding.AssignIDs(out)
	return out, cov
}
