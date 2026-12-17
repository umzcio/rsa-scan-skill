// Package report builds the data model behind the HTML report: findings
// classified under a profile, adjusted by the reviewer's sidecar, and diffed
// against an optional baseline scan.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"rsascan/internal/finding"
	"rsascan/internal/rules"
)

// ReviewDetector is the Detector value of findings the reviewer adds.
const ReviewDetector = "review.manual"

// Review is the reviewer's sidecar (see docs/review-format.md).
type Review struct {
	Version  int                    `json:"version"` // 1
	Findings map[string]ReviewEntry `json:"findings"`
	Added    []finding.Finding      `json:"added"` // findings the reviewer adds (implicit crypto, infrastructure); IDs assigned on load, Detector forced to "review.manual"
}

// ReviewEntry is the reviewer's verdict on one finding.
type ReviewEntry struct {
	Status            string `json:"status"` // "confirmed" | "false-positive" | ""
	Reason            string `json:"reason,omitempty"`
	Note              string `json:"note,omitempty"`
	Severity          string `json:"severity,omitempty"`          // override
	DataLifetimeYears int    `json:"dataLifetimeYears,omitempty"` // >=10 on a key-exchange finding raises severity one level (max critical) unless Severity is set
	CNSACategory      string `json:"cnsaCategory,omitempty"`      // override under the cnsa2 profile
}

// LoadReview reads and validates the shape of a review sidecar. Whether the
// IDs exist in a scan is checked by Build.
func LoadReview(path string) (Review, error) {
	var rev Review
	b, err := os.ReadFile(path)
	if err != nil {
		return rev, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rev); err != nil {
		return rev, fmt.Errorf("review %s: %w", path, err)
	}
	if rev.Version != 1 {
		return rev, fmt.Errorf("review %s: version %d not supported (want 1)", path, rev.Version)
	}
	for id, e := range rev.Findings {
		switch e.Status {
		case "", "confirmed", "false-positive":
		default:
			return rev, fmt.Errorf("review %s: finding %s: status %q (want confirmed, false-positive or empty)", path, id, e.Status)
		}
		if e.Severity != "" && !validSeverity(rules.Severity(e.Severity)) {
			return rev, fmt.Errorf("review %s: finding %s: severity %q (want critical, high, medium, low or info)", path, id, e.Severity)
		}
		if e.DataLifetimeYears < 0 {
			return rev, fmt.Errorf("review %s: finding %s: dataLifetimeYears %d is negative", path, id, e.DataLifetimeYears)
		}
	}
	for i := range rev.Added {
		f := &rev.Added[i]
		switch f.Surface {
		case "code", "local", "live":
		default:
			return rev, fmt.Errorf("review %s: added[%d]: surface %q (want code, local or live)", path, i, f.Surface)
		}
		if f.Algorithm == "" || f.Path == "" {
			return rev, fmt.Errorf("review %s: added[%d]: algorithm and path are required", path, i)
		}
		switch f.Control {
		case "":
			f.Control = "you"
		case "you", "vendor", "ca":
		default:
			return rev, fmt.Errorf("review %s: added[%d]: control %q (want you, vendor or ca)", path, i, f.Control)
		}
		f.Detector = ReviewDetector
	}
	// The reviewer writes these by hand, but findings added here flow into
	// the report beside scanner findings; they get the same one-line,
	// capped treatment so no entry can break the listing either way.
	for i := range rev.Added {
		sanitizeAddedFinding(&rev.Added[i])
	}
	finding.AssignIDs(rev.Added)
	return rev, nil
}

var severityOrder = []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low, rules.Info}

func validSeverity(s rules.Severity) bool { return slices.Contains(severityOrder, s) }

// sevRank orders severities, critical first.
func sevRank(s rules.Severity) int {
	if i := slices.Index(severityOrder, s); i >= 0 {
		return i
	}
	return len(severityOrder)
}

// raise lifts a severity one level, stopping at critical.
func raise(s rules.Severity) rules.Severity {
	if i := slices.Index(severityOrder, s); i > 0 {
		return severityOrder[i-1]
	}
	return s
}
