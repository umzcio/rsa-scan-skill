package live

import (
	"context"
	"slices"

	"rsascan/internal/finding"
)

// Dedupe drops repeated targets (same address and protocol), keeping order.
func Dedupe(targets []Target) []Target {
	seen := map[string]bool{}
	var out []Target
	for _, t := range targets {
		k := string(t.Proto) + "|" + t.Addr()
		if !seen[k] {
			seen[k] = true
			out = append(out, t)
		}
	}
	return out
}

// Scan probes each target in turn and merges the results. A target counts as
// reached (Coverage.TargetsOK) if it yielded findings or no network failure.
// It does not assign finding IDs.
func Scan(ctx context.Context, targets []Target, o ProbeOptions) ([]finding.Finding, finding.Coverage) {
	cov := finding.Coverage{Skipped: []finding.Skip{}, TargetsOK: []string{}}
	var all []finding.Finding
	for _, t := range Dedupe(targets) {
		var fs []finding.Finding
		var sk []finding.Skip
		switch t.Proto {
		case "ssh":
			fs, sk = ProbeSSH(ctx, t, o)
		default:
			fs, sk = ProbeTLS(ctx, t, o)
		}
		failed := false
		for _, s := range sk {
			switch s.Reason {
			case "unreachable", "refused", "timeout", "malformed":
				failed = true
			}
		}
		if (len(fs) > 0 || !failed) && !slices.Contains(cov.TargetsOK, t.Addr()) {
			cov.TargetsOK = append(cov.TargetsOK, t.Addr())
		}
		all = append(all, fs...)
		cov.Skipped = append(cov.Skipped, sk...)
	}
	return all, cov
}
