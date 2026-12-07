// Package rules decides severity, pass/fail and deadlines for findings under
// a profile. The rules are data: rules.json is embedded and every rule cites
// its sources (see docs/rules-sources.md).
package rules

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"rsascan/internal/finding"
)

//go:embed rules.json
var rulesJSON []byte

// Profile selects the rule set findings are judged against.
type Profile string // "general" | "cnsa2"

// Profiles.
const (
	General Profile = "general" // NIST IR 8547
	CNSA2   Profile = "cnsa2"   // NSA CNSA 2.0
)

// Severity ranks a finding.
type Severity string // "critical" | "high" | "medium" | "low" | "info"

// Severities.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// Classification is the judgement of one finding under one profile.
type Classification struct {
	Severity          Severity `json:"severity"`
	Passes            bool     `json:"passes"` // algorithm acceptable under profile
	QuantumVulnerable bool     `json:"quantumVulnerable"`
	WeakToday         bool     `json:"weakToday"`    // classically weak (MD5, SHA-1, RC4, 3DES, RSA<2048, TLS<1.2)
	FailsBy           []int    `json:"failsBy"`      // general: subset of {2030,2035}; cnsa2: per-category years (e.g. 2030, 2033)
	CNSACategory      string   `json:"cnsaCategory"` // cnsa2 only: "web" | "network" | "signing" | "os" | "other"
	Replacement       string   `json:"replacement"`
	Sources           []string `json:"sources"` // source IDs from rules.json
	Note              string   `json:"note"`    // cnsa2: "CNSA 1.0 interim — allowed until <category year>" for CNSA 1.0 algorithms
}

// Source is one document the rules are drawn from.
type Source struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Publisher string `json:"publisher"`
	Date      string `json:"date"`
	URL       string `json:"url"`
	Retrieved string `json:"retrieved"` // "primary" | "secondary"
	Note      string `json:"note,omitempty"`
}

// ProfileRule is an algorithm's verdict under one profile.
type ProfileRule struct {
	Pass   bool     `json:"pass,omitempty"`
	PassIf []string `json:"passIf,omitempty"` // conditions; any match passes
	// InterimIf (cnsa2 only): conditions under which a non-passing algorithm
	// is a CNSA 1.0 interim algorithm, allowed until the category year.
	InterimIf []string `json:"interimIf,omitempty"`
	FailsBy   []int    `json:"failsBy,omitempty"` // general only; cnsa2 years come from categories
}

// ConditionalSources adds source IDs when a condition holds.
type ConditionalSources struct {
	When    string   `json:"when"`
	Sources []string `json:"sources"`
}

// Algorithm is the rule for one canonical algorithm name.
type Algorithm struct {
	Name              string                        `json:"name"`
	Description       string                        `json:"description"`
	QuantumVulnerable bool                          `json:"quantumVulnerable"`
	WeakToday         []string                      `json:"weakToday,omitempty"` // conditions, or "always"
	General           ProfileRule                   `json:"general"`
	CNSA2             ProfileRule                   `json:"cnsa2"`
	ExtraSources      []ConditionalSources          `json:"extraSources,omitempty"`
	Replacement       map[Profile]map[string]string `json:"replacement"` // profile → "key-exchange"|"default" → text
	Sources           []string                      `json:"sources"`
}

// GeneralTable holds general-profile settings not tied to one algorithm.
type GeneralTable struct {
	WeakTodayFailsBy []int    `json:"weakTodayFailsBy"`
	Sources          []string `json:"sources"`
}

// WeakSignatureHashes marks signatures made with a weak hash as weak today.
type WeakSignatureHashes struct {
	Attr        string             `json:"attr"`
	Contains    []string           `json:"contains"` // matched against the lowercased attr with "-" and "_" removed
	Description string             `json:"description"`
	Replacement map[Profile]string `json:"replacement"`
	Sources     []string           `json:"sources"`
}

// LongLived identifies signatures that are hard to replace once deployed.
type LongLived struct {
	DetectorContains []string          `json:"detectorContains"`
	Attrs            map[string]string `json:"attrs"`
	Description      string            `json:"description"`
	Sources          []string          `json:"sources"`
}

// Category is a CNSA 2.0 system category and its transition dates.
type Category struct {
	ID              string `json:"id"`
	Description     string `json:"description"`
	SupportPreferBy int    `json:"supportPreferBy,omitempty"`
	ExclusiveBy     int    `json:"exclusiveBy"`
}

// CategoryMatch maps detector IDs to a CNSA 2.0 category. Every non-empty
// field must match.
type CategoryMatch struct {
	DetectorPrefix   string `json:"detectorPrefix,omitempty"`
	DetectorContains string `json:"detectorContains,omitempty"`
	Category         string `json:"category"`
}

// ProcurementNote is the CNSA 2.0 acquisition milestone, shown as a note only.
type ProcurementNote struct {
	Date    string   `json:"date"`
	Text    string   `json:"text"`
	Sources []string `json:"sources"`
}

// CNSA2Table holds the cnsa2 category dates and mapping.
type CNSA2Table struct {
	Sources         []string        `json:"sources"`
	Categories      []Category      `json:"categories"`
	Mapping         []CategoryMatch `json:"mapping"`
	DefaultCategory string          `json:"defaultCategory"`
	InterimNote     string          `json:"interimNote"` // "{year}" is replaced by the category's exclusive-use year
	ProcurementNote ProcurementNote `json:"procurementNote"`
}

// SeverityRule is one row of the ordered severity table; the first row whose
// set conditions all hold decides the severity.
type SeverityRule struct {
	Severity          Severity      `json:"severity"`
	Description       string        `json:"description"`
	DetectorPrefix    string        `json:"detectorPrefix,omitempty"`
	ControlNot        string        `json:"controlNot,omitempty"`
	Use               []finding.Use `json:"use,omitempty"`
	Known             *bool         `json:"known,omitempty"` // algorithm has a rule
	Passes            *bool         `json:"passes,omitempty"`
	QuantumVulnerable *bool         `json:"quantumVulnerable,omitempty"`
	WeakToday         *bool         `json:"weakToday,omitempty"`
	LongLived         *bool         `json:"longLived,omitempty"`
}

// Rules is the parsed rules.json.
type Rules struct {
	Version             string              `json:"version"`
	Sources             []Source            `json:"sources"`
	General             GeneralTable        `json:"general"`
	Algorithms          []Algorithm         `json:"algorithms"`
	WeakSignatureHashes WeakSignatureHashes `json:"weakSignatureHashes"`
	LongLived           LongLived           `json:"longLived"`
	CNSA2               CNSA2Table          `json:"cnsa2"`
	Severity            []SeverityRule      `json:"severity"`

	conds map[string]condition
}

// Load parses the embedded rules.json.
func Load() (*Rules, error) { return parse(rulesJSON) }

// ParseProfile parses a --profile value; "" means general.
func ParseProfile(s string) (Profile, error) {
	switch Profile(s) {
	case "", General:
		return General, nil
	case CNSA2:
		return CNSA2, nil
	}
	return "", fmt.Errorf("unknown profile %q (want general or cnsa2)", s)
}

// Source returns the source with the given ID, or nil.
func (r *Rules) Source(id string) *Source {
	for i := range r.Sources {
		if r.Sources[i].ID == id {
			return &r.Sources[i]
		}
	}
	return nil
}

// Algorithm returns the rule for a canonical algorithm name, or nil.
func (r *Rules) Algorithm(name string) *Algorithm {
	for i := range r.Algorithms {
		if strings.EqualFold(r.Algorithms[i].Name, name) {
			return &r.Algorithms[i]
		}
	}
	return nil
}

// Category returns the CNSA 2.0 category with the given ID, or nil.
func (r *Rules) Category(id string) *Category {
	for i := range r.CNSA2.Categories {
		if r.CNSA2.Categories[i].ID == id {
			return &r.CNSA2.Categories[i]
		}
	}
	return nil
}

// Classify judges one finding under profile p ("" means general).
func (r *Rules) Classify(f finding.Finding, p Profile) Classification {
	return r.ClassifyWithCategory(f, p, "")
}

// ProcurementNote returns the CNSA 2.0 acquisition note text for profile p,
// or "" under any other profile.
func (r *Rules) ProcurementNote(p Profile) string {
	if p != CNSA2 {
		return ""
	}
	return r.CNSA2.ProcurementNote.Text
}

// ClassifyWithCategory is Classify with the cnsa2 category forced to the
// given ID (a reviewer's override). An empty or unknown category, or a
// profile other than cnsa2, behaves as Classify.
func (r *Rules) ClassifyWithCategory(f finding.Finding, p Profile, category string) Classification {
	if p == "" {
		p = General
	}
	var c Classification
	a := r.Algorithm(f.Algorithm)
	weakSig := r.weakSignature(f)
	c.WeakToday = weakSig
	if a != nil {
		pr := a.General
		if p == CNSA2 {
			pr = a.CNSA2
		}
		c.QuantumVulnerable = a.QuantumVulnerable
		c.WeakToday = c.WeakToday || r.anyCond(a.WeakToday, f)
		c.Passes = (pr.Pass || r.anyCond(pr.PassIf, f)) && !c.WeakToday
		c.Sources = append(c.Sources, a.Sources...)
		for _, es := range a.ExtraSources {
			if r.conds[es.When].eval(f) {
				c.Sources = append(c.Sources, es.Sources...)
			}
		}
	}
	if weakSig {
		c.Sources = append(c.Sources, r.WeakSignatureHashes.Sources...)
	}
	needsWork := c.WeakToday || (a != nil && (!c.Passes || c.QuantumVulnerable))

	switch p {
	case General:
		if needsWork && a != nil {
			c.FailsBy = append(c.FailsBy, a.General.FailsBy...)
		}
		if c.WeakToday {
			c.FailsBy = append(c.FailsBy, r.General.WeakTodayFailsBy...)
		}
		if len(c.FailsBy) > 0 {
			c.Sources = append(c.Sources, r.General.Sources...)
		}
	case CNSA2:
		cat := r.category(f.Detector)
		if o := r.Category(category); o != nil {
			cat = o
		}
		c.CNSACategory = cat.ID
		if needsWork {
			c.FailsBy = []int{cat.ExclusiveBy}
		}
		if a != nil && !c.Passes && !c.WeakToday && r.anyCond(a.CNSA2.InterimIf, f) {
			c.Note = strings.ReplaceAll(r.CNSA2.InterimNote, "{year}", strconv.Itoa(cat.ExclusiveBy))
		}
		c.Sources = append(c.Sources, r.CNSA2.Sources...)
	}
	slices.Sort(c.FailsBy)
	c.FailsBy = slices.Compact(c.FailsBy)
	c.Sources = dedupe(c.Sources)

	if needsWork {
		if a != nil && (!c.Passes || c.QuantumVulnerable) {
			c.Replacement = a.replacement(p, f.Use)
		}
		if c.Replacement == "" && weakSig {
			c.Replacement = r.WeakSignatureHashes.Replacement[p]
		}
	}
	c.Severity = r.severity(f, c, a != nil)
	return c
}

func (a *Algorithm) replacement(p Profile, u finding.Use) string {
	m := a.Replacement[p]
	if u == "key-exchange" || u == "encryption" {
		if s, ok := m["key-exchange"]; ok {
			return s
		}
	}
	return m["default"]
}

func (r *Rules) weakSignature(f finding.Finding) bool {
	v := strings.ToLower(f.Attrs[r.WeakSignatureHashes.Attr])
	v = strings.NewReplacer("-", "", "_", "").Replace(v)
	if v == "" {
		return false
	}
	for _, s := range r.WeakSignatureHashes.Contains {
		if strings.Contains(v, s) {
			return true
		}
	}
	return false
}

func (r *Rules) longLived(f finding.Finding) bool {
	for _, s := range r.LongLived.DetectorContains {
		if strings.Contains(f.Detector, s) {
			return true
		}
	}
	for k, v := range r.LongLived.Attrs {
		if strings.EqualFold(f.Attrs[k], v) {
			return true
		}
	}
	return false
}

func (r *Rules) category(detector string) *Category {
	for _, m := range r.CNSA2.Mapping {
		if strings.HasPrefix(detector, m.DetectorPrefix) && strings.Contains(detector, m.DetectorContains) {
			return r.Category(m.Category)
		}
	}
	return r.Category(r.CNSA2.DefaultCategory)
}

func (r *Rules) severity(f finding.Finding, c Classification, known bool) Severity {
	for _, s := range r.Severity {
		if s.DetectorPrefix != "" && !strings.HasPrefix(f.Detector, s.DetectorPrefix) {
			continue
		}
		if s.ControlNot != "" && string(f.Control) == s.ControlNot {
			continue
		}
		if len(s.Use) > 0 && !slices.Contains(s.Use, f.Use) {
			continue
		}
		if !boolMatch(s.Known, known) || !boolMatch(s.Passes, c.Passes) ||
			!boolMatch(s.QuantumVulnerable, c.QuantumVulnerable) ||
			!boolMatch(s.WeakToday, c.WeakToday) || !boolMatch(s.LongLived, r.longLived(f)) {
			continue
		}
		return s.Severity
	}
	return Low // unreachable: parse requires a catch-all last row
}

func boolMatch(want *bool, got bool) bool { return want == nil || *want == got }

func (r *Rules) anyCond(conds []string, f finding.Finding) bool {
	for _, s := range conds {
		if s == "always" || r.conds[s].eval(f) {
			return true
		}
	}
	return false
}

func dedupe(ss []string) []string {
	var out []string
	for _, s := range ss {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// condition is "<field><op><value>": field keySize (int; ops < <= > >= == !=)
// or curve / paramSet (string; ops == !=, value may list alternatives with
// "|"). An unknown (zero) field value never matches.
type condition struct {
	field, op string
	n         int
	alts      []string
}

func parseCondition(s string) (condition, error) {
	for _, op := range []string{"<=", ">=", "==", "!=", "<", ">"} {
		i := strings.Index(s, op)
		if i <= 0 {
			continue
		}
		c := condition{field: s[:i], op: op}
		val := s[i+len(op):]
		switch c.field {
		case "keySize":
			n, err := strconv.Atoi(val)
			if err != nil {
				return c, fmt.Errorf("condition %q: %v", s, err)
			}
			c.n = n
		case "curve", "paramSet":
			if op != "==" && op != "!=" {
				return c, fmt.Errorf("condition %q: %s supports only == and !=", s, c.field)
			}
			c.alts = strings.Split(val, "|")
		default:
			return c, fmt.Errorf("condition %q: unknown field %q", s, c.field)
		}
		return c, nil
	}
	return condition{}, fmt.Errorf("condition %q: no operator", s)
}

func (c condition) eval(f finding.Finding) bool {
	if c.field == "keySize" {
		k := f.KeySize
		if k == 0 {
			return false
		}
		switch c.op {
		case "<":
			return k < c.n
		case "<=":
			return k <= c.n
		case ">":
			return k > c.n
		case ">=":
			return k >= c.n
		case "==":
			return k == c.n
		case "!=":
			return k != c.n
		}
		return false
	}
	v := f.Curve
	if c.field == "paramSet" {
		v = f.Attrs["paramSet"]
	}
	if v == "" {
		return false
	}
	in := slices.ContainsFunc(c.alts, func(a string) bool { return strings.EqualFold(a, v) })
	return in == (c.op == "==")
}

func parse(b []byte) (*Rules, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r Rules
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("rules.json: %w", err)
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("rules.json: %w", err)
	}
	return &r, nil
}

func (r *Rules) validate() error {
	if r.Version == "" {
		return fmt.Errorf("missing version")
	}
	r.conds = map[string]condition{}
	addCond := func(s string) error {
		if s == "always" {
			return nil
		}
		c, err := parseCondition(s)
		if err != nil {
			return err
		}
		r.conds[s] = c
		return nil
	}
	checkSources := func(where string, ids []string) error {
		for _, id := range ids {
			if r.Source(id) == nil {
				return fmt.Errorf("%s: unknown source %q", where, id)
			}
		}
		return nil
	}
	checkYears := func(where string, ys []int) error {
		for _, y := range ys {
			if y != 2030 && y != 2035 {
				return fmt.Errorf("%s: general failsBy year %d not in {2030, 2035}", where, y)
			}
		}
		return nil
	}

	if err := checkSources("general", r.General.Sources); err != nil {
		return err
	}
	if err := checkYears("general.weakTodayFailsBy", r.General.WeakTodayFailsBy); err != nil {
		return err
	}
	for _, a := range r.Algorithms {
		if a.Name == "" {
			return fmt.Errorf("algorithm with no name")
		}
		if err := checkSources(a.Name, a.Sources); err != nil {
			return err
		}
		if err := checkYears(a.Name, a.General.FailsBy); err != nil {
			return err
		}
		if len(a.CNSA2.FailsBy) > 0 {
			return fmt.Errorf("%s: cnsa2 years come from categories, not failsBy", a.Name)
		}
		if len(a.General.InterimIf) > 0 {
			return fmt.Errorf("%s: interimIf is cnsa2 only", a.Name)
		}
		if len(a.CNSA2.InterimIf) > 0 && !strings.Contains(r.CNSA2.InterimNote, "{year}") {
			return fmt.Errorf("%s: interimIf needs a cnsa2.interimNote containing {year}", a.Name)
		}
		for p := range a.Replacement {
			if p != General && p != CNSA2 {
				return fmt.Errorf("%s: replacement for unknown profile %q", a.Name, p)
			}
		}
		conds := slices.Concat(a.WeakToday, a.General.PassIf, a.CNSA2.PassIf, a.CNSA2.InterimIf)
		for _, es := range a.ExtraSources {
			conds = append(conds, es.When)
			if err := checkSources(a.Name, es.Sources); err != nil {
				return err
			}
		}
		for _, s := range conds {
			if err := addCond(s); err != nil {
				return fmt.Errorf("%s: %w", a.Name, err)
			}
		}
	}
	for where, ids := range map[string][]string{
		"weakSignatureHashes": r.WeakSignatureHashes.Sources,
		"longLived":           r.LongLived.Sources,
		"cnsa2":               r.CNSA2.Sources,
		"cnsa2.procurement":   r.CNSA2.ProcurementNote.Sources,
	} {
		if err := checkSources(where, ids); err != nil {
			return err
		}
	}
	for _, c := range r.CNSA2.Categories {
		if c.ExclusiveBy == 0 || c.ExclusiveBy == 2027 {
			return fmt.Errorf("cnsa2 category %q: bad exclusiveBy %d", c.ID, c.ExclusiveBy)
		}
	}
	if r.Category(r.CNSA2.DefaultCategory) == nil {
		return fmt.Errorf("cnsa2: unknown default category %q", r.CNSA2.DefaultCategory)
	}
	for _, m := range r.CNSA2.Mapping {
		if m.DetectorPrefix == "" && m.DetectorContains == "" {
			return fmt.Errorf("cnsa2 mapping to %q matches everything", m.Category)
		}
		if r.Category(m.Category) == nil {
			return fmt.Errorf("cnsa2 mapping: unknown category %q", m.Category)
		}
	}
	if len(r.Severity) == 0 {
		return fmt.Errorf("empty severity table")
	}
	for _, s := range r.Severity {
		switch s.Severity {
		case Critical, High, Medium, Low, Info:
		default:
			return fmt.Errorf("unknown severity %q", s.Severity)
		}
	}
	last := r.Severity[len(r.Severity)-1]
	if last.DetectorPrefix != "" || last.ControlNot != "" || len(last.Use) > 0 || last.Known != nil ||
		last.Passes != nil || last.QuantumVulnerable != nil || last.WeakToday != nil || last.LongLived != nil {
		return fmt.Errorf("last severity row must have no conditions (catch-all)")
	}
	return nil
}
