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
	Fixed           []finding.Finding      `json:"fixed"`       // in the baseline, absent now; nil without a baseline
	Counts          map[rules.Severity]int `json:"counts"`      // Rows only, every severity present
	FailsBy         map[int]int            `json:"failsBy"`     // Rows failing by each year (a row counts once per year)
	VendorCount     int                    `json:"vendorCount"` // Rows the user cannot fix (control "vendor" or "ca"); still in Counts
	HasBaseline     bool                   `json:"hasBaseline"`
	GeneratedAt     time.Time              `json:"generatedAt"`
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
		for _, f := range baseline.Findings {
			if !curIDs[f.ID] && f.Detector != ReviewDetector {
				m.Fixed = append(m.Fixed, f)
			}
		}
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
