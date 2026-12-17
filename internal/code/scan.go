package code

import (
	"fmt"

	"rsascan/internal/finding"
)

// Scan walks root (a directory or one file), runs every code-surface detector
// over the files it reads, and returns the findings with stable IDs together
// with coverage. Walk's skips are joined by skips the detectors add (an
// unparsed PKCS#12 file, a malformed key file).
//
// A detector panic on one file is contained: the file is recorded in coverage
// as skipped with the panic as the detail, and every other file, root and
// surface keeps its findings and its CBOM.
func Scan(root string, opt Options) ([]finding.Finding, finding.Coverage) {
	out := []finding.Finding{}
	var extra []finding.Skip
	cov := Walk(root, opt, func(f File) {
		fds, skips := detectFile(f)
		out = append(out, fds...)
		extra = append(extra, skips...)
	})
	cov.Skipped = append(cov.Skipped, extra...)
	finding.AssignIDs(out)
	return out, cov
}

// detectFile runs every code detector over one file. A panic anywhere in the
// detectors becomes a single "unreadable" skip for the file, so one crafted
// file cannot abort the whole scan.
func detectFile(f File) ([]finding.Finding, []finding.Skip) {
	return containPanics(f, func() ([]finding.Finding, []finding.Skip) {
		var fds []finding.Finding
		fds = append(fds, DetectSource(f)...)
		fds = append(fds, DetectConfig(f)...)
		fds = append(fds, DetectDeps(f)...)
		keys, ks := DetectKeys(f)
		fds = append(fds, keys...)
		return fds, ks
	})
}

// containPanics runs run, turning a panic in it into one "unreadable" skip
// for the file instead of a crashed scan.
func containPanics(f File, run func() ([]finding.Finding, []finding.Skip)) (fds []finding.Finding, skips []finding.Skip) {
	defer func() {
		if r := recover(); r != nil {
			// This skip does not pass through Marshal's sanitization as a
			// whole-scan field would, so it carries its own: the file name
			// and the panic text (which can quote attacker bytes) must each
			// be one line of visible text.
			fds, skips = nil, []finding.Skip{{
				Path:   finding.Sanitize(f.Rel),
				Reason: "unreadable",
				Detail: "detector failed: " + panicMessage(r),
			}}
		}
	}()
	return run()
}

// panicMessage renders a recovered panic value as one line of bounded text.
// The path is already in the skip; the message names the failure, and the
// detail carries no stack (it is long, and the value can hold attacker bytes).
func panicMessage(r any) string {
	var s string
	switch v := r.(type) {
	case error:
		s = v.Error()
	case string:
		s = v
	default:
		s = fmt.Sprintf("%T", v)
	}
	// Bound the message and make it one line of printable text: the panic
	// value can be attacker-controlled (an index message quotes the input).
	if len(s) > 200 {
		s = s[:200]
	}
	return finding.EscapeOneLine(s)
}
