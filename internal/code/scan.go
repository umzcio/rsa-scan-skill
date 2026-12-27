package code

import (
	"fmt"
	"slices"
	"time"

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
		if room := maxScanFindings - len(out); len(fds) > room {
			extra = append(extra, finding.Skip{Path: finding.Sanitize(f.Rel), Reason: "match-limit",
				Detail: fmt.Sprintf("%d findings left out: this scan reached its limit of %d", len(fds)-room, maxScanFindings)})
			fds = fds[:room]
		}
		out = append(out, fds...)
		extra = append(extra, skips...)
	})
	cov.Skipped = append(cov.Skipped, extra...)
	finding.AssignIDs(out)
	return out, cov
}

// Limits that keep one hostile or generated file from exhausting memory or
// stalling the scan. Real code is nowhere near them; reaching one is recorded
// in coverage.
const (
	maxKindFindings = 100     // per detector, algorithm, curve and key size in one file
	maxScanFindings = 200_000 // per scanned root
)

// fileTimeout bounds the detectors' time on one file. Tests shorten it.
var fileTimeout = 30 * time.Second

// detectAll runs every code detector over one file. Tests replace it.
var detectAll = func(f File) ([]finding.Finding, []finding.Skip) {
	var fds []finding.Finding
	fds = append(fds, DetectSource(f)...)
	fds = append(fds, DetectConfig(f)...)
	fds = append(fds, DetectDeps(f)...)
	keys, ks := DetectKeys(f)
	fds = append(fds, keys...)
	return fds, ks
}

// detectFile runs the detectors over one file within fileTimeout. A panic
// becomes an "unreadable" skip and a file that takes too long a "timeout"
// skip, so one crafted file cannot abort or stall the whole scan; repeats of
// one kind of finding beyond maxKindFindings become a "match-limit" skip.
func detectFile(f File) ([]finding.Finding, []finding.Skip) {
	type result struct {
		fds   []finding.Finding
		skips []finding.Skip
	}
	done := make(chan result, 1)
	go func() {
		fds, skips := containPanics(f, func() ([]finding.Finding, []finding.Skip) { return detectAll(f) })
		done <- result{fds, skips}
	}()
	timer := time.NewTimer(fileTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return limitKinds(f, r.fds, r.skips)
	case <-timer.C:
		// The detector goroutine is abandoned; it only reads f.
		return nil, []finding.Skip{{Path: finding.Sanitize(f.Rel), Reason: "timeout",
			Detail: "detectors did not finish within " + fileTimeout.String()}}
	}
}

// limitKinds keeps the first maxKindFindings findings of each kind in a file
// and records how many it left out.
func limitKinds(f File, fds []finding.Finding, skips []finding.Skip) ([]finding.Finding, []finding.Skip) {
	type kind struct {
		detector, alg, curve string
		size                 int
		use                  finding.Use
	}
	seen := map[kind]int{}
	kept, dropped := fds[:0], 0
	for _, fd := range fds {
		k := kind{fd.Detector, fd.Algorithm, fd.Curve, fd.KeySize, fd.Use}
		if seen[k]++; seen[k] > maxKindFindings {
			dropped++
			continue
		}
		kept = append(kept, fd)
	}
	if dropped > 0 {
		skips = append(skips, finding.Skip{Path: finding.Sanitize(f.Rel), Reason: "match-limit",
			Detail: fmt.Sprintf("%d repeated matches left out: at most %d of one kind are listed per file", dropped, maxKindFindings)})
	}
	return slices.Clip(kept), skips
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
