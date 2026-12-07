package report

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"rsascan/internal/finding"
	"rsascan/internal/rules"
)

// Row is one finding with its classification and the reviewer's verdict.
type Row struct {
	finding.Finding
	rules.Classification
	Review ReviewEntry `json:"review"`
	Delta  string      `json:"delta,omitempty"` // "new" | "unchanged"; empty without a baseline and for reviewer-added findings
}

// Model is everything the report shows.
type Model struct {
	Scan            finding.Scan           `json:"scan"`
	Profile         rules.Profile          `json:"profile"`
	RulesVersion    string                 `json:"rulesVersion"`
	Sources         []rules.Source         `json:"sources"`         // cited by any row, sorted by ID
	ProcurementNote string                 `json:"procurementNote"` // non-empty only under cnsa2
	Rows            []Row                  `json:"rows"`            // false positives excluded
	FalsePositives  []Row                  `json:"falsePositives"`
	Fixed           []finding.Finding      `json:"fixed"`        // in the baseline, absent now although this scan looked again; nil without a baseline
	NotRescanned    []finding.Finding      `json:"notRescanned"` // in the baseline, absent now, but outside this scan's scope or coverage; nil without a baseline
	Baseline        *BaselineInfo          `json:"baseline,omitempty"`
	Counts          map[rules.Severity]int `json:"counts"`      // Rows only, every severity present
	FailsBy         map[int]int            `json:"failsBy"`     // Rows failing by each year (a row counts once per year)
	VendorCount     int                    `json:"vendorCount"` // Rows the user cannot fix (control "vendor" or "ca"); still in Counts
	HasBaseline     bool                   `json:"hasBaseline"`
	GeneratedAt     time.Time              `json:"generatedAt"`
}

// BaselineInfo describes the baseline a report is compared with.
type BaselineInfo struct {
	StartedAt    time.Time `json:"startedAt"`
	Scope        []string  `json:"scope"`
	ScopeDiffers bool      `json:"scopeDiffers"` // the baseline and this scan covered different scopes
}

// Build classifies the scan's findings (plus the review's added findings)
// under profile p, applies the review and diffs against baseline.
func Build(s finding.Scan, r *rules.Rules, p rules.Profile, rev *Review, baseline *finding.Scan) (Model, error) {
	if p == "" {
		p = rules.General
	}
	m := Model{
		Scan: s, Profile: p, RulesVersion: r.Version,
		ProcurementNote: r.ProcurementNote(p),
		Counts:          map[rules.Severity]int{},
		FailsBy:         map[int]int{},
		HasBaseline:     baseline != nil,
		GeneratedAt:     time.Now().UTC(),
	}
	for _, sev := range severityOrder {
		m.Counts[sev] = 0
	}
	var entries map[string]ReviewEntry
	var added []finding.Finding
	if rev != nil {
		entries, added = rev.Findings, rev.Added
	}

	known := map[string]bool{}
	for _, f := range s.Findings {
		known[f.ID] = true
	}
	for _, f := range added {
		known[f.ID] = true
	}
	var unknown []string
	for id, e := range entries {
		if !known[id] {
			unknown = append(unknown, id)
		}
		if e.CNSACategory != "" && r.Category(e.CNSACategory) == nil {
			return m, fmt.Errorf("review: finding %s: unknown cnsaCategory %q", id, e.CNSACategory)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return m, fmt.Errorf("review: unknown finding IDs: %s", strings.Join(unknown, ", "))
	}

	var baseIDs map[string]bool
	if baseline != nil {
		baseIDs = map[string]bool{}
		for _, f := range baseline.Findings {
			baseIDs[f.ID] = true
		}
		curIDs := map[string]bool{}
		for _, f := range s.Findings {
			curIDs[f.ID] = true
		}
		m.Fixed = []finding.Finding{}
		m.NotRescanned = []finding.Finding{}
		looked := rescanned(s, *baseline)
		for _, f := range baseline.Findings {
			switch {
			case curIDs[f.ID] || f.Detector == ReviewDetector:
			case looked(f):
				m.Fixed = append(m.Fixed, f)
			default:
				m.NotRescanned = append(m.NotRescanned, f)
			}
		}
		scope := slices.Clone(baseline.Scope)
		if scope == nil {
			scope = []string{}
		}
		m.Baseline = &BaselineInfo{StartedAt: baseline.StartedAt, Scope: scope,
			ScopeDiffers: !sameScope(baseline.Scope, s.Scope)}
	}

	cited := map[string]bool{}
	row := func(f finding.Finding, delta string) {
		e := entries[f.ID]
		c := r.ClassifyWithCategory(f, p, e.CNSACategory)
		if e.Severity != "" {
			c.Severity = rules.Severity(e.Severity)
		} else if e.DataLifetimeYears >= 10 && f.Use == "key-exchange" {
			c.Severity = raise(c.Severity)
		}
		if c.FailsBy == nil {
			c.FailsBy = []int{}
		}
		if c.Sources == nil {
			c.Sources = []string{}
		}
		for _, id := range c.Sources {
			cited[id] = true
		}
		rw := Row{Finding: f, Classification: c, Review: e, Delta: delta}
		if e.Status == "false-positive" {
			m.FalsePositives = append(m.FalsePositives, rw)
			return
		}
		m.Rows = append(m.Rows, rw)
		m.Counts[c.Severity]++
		for _, y := range c.FailsBy {
			m.FailsBy[y]++
		}
		if f.Control == "vendor" || f.Control == "ca" {
			m.VendorCount++
		}
	}
	for _, f := range s.Findings {
		delta := ""
		if baseline != nil {
			delta = "new"
			if baseIDs[f.ID] {
				delta = "unchanged"
			}
		}
		row(f, delta)
	}
	for _, f := range added {
		row(f, "")
	}
	sortRows(m.Rows)
	sortRows(m.FalsePositives)
	if m.Rows == nil {
		m.Rows = []Row{}
	}
	if m.FalsePositives == nil {
		m.FalsePositives = []Row{}
	}

	for _, src := range r.Sources {
		if cited[src.ID] {
			m.Sources = append(m.Sources, src)
		}
	}
	slices.SortFunc(m.Sources, func(a, b rules.Source) int { return cmp.Compare(a.ID, b.ID) })
	if m.Sources == nil {
		m.Sources = []rules.Source{}
	}
	return m, nil
}

var surfaceOrder = []finding.Surface{"code", "local", "live"}

func surfaceRank(s finding.Surface) int {
	if i := slices.Index(surfaceOrder, s); i >= 0 {
		return i
	}
	return len(surfaceOrder)
}

// sortRows orders by severity (critical first), surface (code, local, live),
// path, line, then ID.
func sortRows(rows []Row) {
	slices.SortStableFunc(rows, func(a, b Row) int {
		return cmp.Or(
			cmp.Compare(sevRank(a.Severity), sevRank(b.Severity)),
			cmp.Compare(surfaceRank(a.Surface), surfaceRank(b.Surface)),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.ID, b.ID),
		)
	})
}

// rescanned returns a test of whether the current scan looked again where a
// baseline finding was found: its surface (for code, the same root) is in
// scope, a live target was reached, and its path, or a directory above it,
// was not skipped. Only then can its absence mean it was fixed.
func rescanned(cur, base finding.Scan) func(finding.Finding) bool {
	scope := map[string]bool{}
	anyCode := false
	for _, sc := range cur.Scope {
		scope[sc] = true
		anyCode = anyCode || strings.HasPrefix(sc, "code:")
	}
	var baseRoots []string
	for _, sc := range base.Scope {
		if r, ok := strings.CutPrefix(sc, "code:"); ok {
			baseRoots = append(baseRoots, r)
		}
	}
	var skipped []string
	for _, sk := range cur.Coverage.Skipped {
		if sk.Reason != "not-detectable-v1" { // a note on what v1 cannot see, not a gap in this scan
			skipped = append(skipped, sk.Path)
		}
	}
	return func(f finding.Finding) bool {
		switch f.Surface {
		case "code":
			root := f.Attrs["root"]
			if root == "" && len(baseRoots) == 1 {
				root = baseRoots[0]
			}
			if (root != "" && !scope["code:"+root]) || (root == "" && !anyCode) {
				return false
			}
		case "local":
			if !scope["local"] {
				return false
			}
		case "live":
			if !slices.Contains(cur.Coverage.TargetsOK, f.Path) {
				return false
			}
		default:
			return false
		}
		for _, p := range skipped {
			if f.Path == p || strings.HasPrefix(f.Path, strings.TrimSuffix(p, "/")+"/") {
				return false
			}
			// "." is an unreadable code root: nothing under it was seen.
			if f.Surface == "code" && p == "." {
				return false
			}
			// A store item skipped on its own (e.g. store:codesigning/<sha1>).
			if sha := f.Attrs["sha1"]; sha != "" && p == f.Path+"/"+sha {
				return false
			}
		}
		return true
	}
}

// sameScope reports whether two scopes list the same items, in any order.
func sameScope(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}
