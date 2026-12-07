package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
	"rsascan/internal/rules"
)

func mustRules(t *testing.T) *rules.Rules {
	t.Helper()
	r, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func scanOf(fs ...finding.Finding) finding.Scan {
	finding.AssignIDs(fs)
	return finding.Scan{ScannerVersion: "test", Findings: fs}
}

var (
	rsaKex  = finding.Finding{Surface: "live", Path: "a.example:443", Algorithm: "RSA", KeySize: 2048, Use: "key-exchange", Control: "you", Detector: "live.tls.kex", Evidence: "kex"}
	rsaSig  = finding.Finding{Surface: "code", Path: "src/b.py", Line: 3, Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you", Detector: "code.python.rsa-generate", Evidence: "rsa.generate_private_key"}
	rsaSig2 = finding.Finding{Surface: "code", Path: "src/a.py", Line: 9, Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you", Detector: "code.python.rsa-generate", Evidence: "rsa.generate_private_key"}
	md5     = finding.Finding{Surface: "code", Path: "src/c.py", Algorithm: "MD5", Use: "signature", Control: "you", Detector: "code.python.md5", Evidence: "hashlib.md5"}
	pq      = finding.Finding{Surface: "live", Path: "a.example:443", Algorithm: "X25519MLKEM768", Use: "key-exchange", Control: "you", Detector: "live.tls.pq", Evidence: "pq"}
	vendor  = finding.Finding{Surface: "local", Path: "store:roots", Algorithm: "RSA", KeySize: 2048, Use: "certificate", Control: "vendor", Detector: "local.truststore", Evidence: "root"}
)

func build(t *testing.T, s finding.Scan, p rules.Profile, rev *Review, base *finding.Scan) Model {
	t.Helper()
	m, err := Build(s, mustRules(t), p, rev, base)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func ids(rows []Row) []string {
	var out []string
	for _, r := range rows {
		out = append(out, r.ID)
	}
	return out
}

func TestBuildCountsAndOrder(t *testing.T) {
	s := scanOf(md5, rsaSig, rsaKex, rsaSig2)
	m := build(t, s, rules.General, nil, nil)
	if len(m.Rows) != 4 {
		t.Fatalf("rows = %d", len(m.Rows))
	}
	for i := 1; i < len(m.Rows); i++ {
		a, b := m.Rows[i-1], m.Rows[i]
		if sevRank(a.Severity) > sevRank(b.Severity) {
			t.Errorf("row %d severity %s before %s", i, a.Severity, b.Severity)
		}
	}
	// among same severity and surface: path order
	var codeRSA []string
	for _, r := range m.Rows {
		if r.Algorithm == "RSA" && r.Surface == "code" {
			codeRSA = append(codeRSA, r.Path)
		}
	}
	if !slices.IsSorted(codeRSA) {
		t.Errorf("paths not sorted: %v", codeRSA)
	}
	total := 0
	for _, sev := range []rules.Severity{rules.Critical, rules.High, rules.Medium, rules.Low, rules.Info} {
		n, ok := m.Counts[sev]
		if !ok {
			t.Errorf("Counts missing %s", sev)
		}
		total += n
	}
	if total != 4 {
		t.Errorf("counts total = %d, want 4 (%v)", total, m.Counts)
	}
	if m.HasBaseline || m.Fixed != nil || m.Rows[0].Delta != "" {
		t.Error("no baseline: no delta")
	}
	if m.RulesVersion == "" || len(m.Sources) == 0 || !slices.IsSortedFunc(m.Sources, func(a, b rules.Source) int { return strings.Compare(a.ID, b.ID) }) {
		t.Error("sources/rules version")
	}
	if m.ProcurementNote != "" {
		t.Error("procurement note only under cnsa2")
	}
	if m2 := build(t, s, rules.CNSA2, nil, nil); m2.ProcurementNote == "" {
		t.Error("cnsa2 needs procurement note")
	}
}

func TestReviewFalsePositive(t *testing.T) {
	s := scanOf(rsaSig, md5)
	before := build(t, s, rules.General, nil, nil)
	rev := &Review{Version: 1, Findings: map[string]ReviewEntry{s.Findings[0].ID: {Status: "false-positive", Reason: "test fixture"}}}
	m := build(t, s, rules.General, rev, nil)
	if len(m.Rows) != 1 || len(m.FalsePositives) != 1 || m.FalsePositives[0].Review.Reason != "test fixture" {
		t.Fatalf("rows=%d fp=%d", len(m.Rows), len(m.FalsePositives))
	}
	sum := func(m Model) (n int) {
		for _, c := range m.Counts {
			n += c
		}
		return
	}
	if sum(m) != sum(before)-1 {
		t.Errorf("counts %v vs %v", m.Counts, before.Counts)
	}
}

func TestReviewSeverityOverrideAndLifetime(t *testing.T) {
	// MD5 signature is not key exchange; use RSA kex and check baseline severity first.
	s := scanOf(rsaKex, rsaSig)
	base := build(t, s, rules.General, nil, nil)
	var kex, sig Row
	for _, r := range base.Rows {
		if r.Use == "key-exchange" {
			kex = r
		} else {
			sig = r
		}
	}
	rev := &Review{Version: 1, Findings: map[string]ReviewEntry{
		kex.ID: {Severity: "medium", DataLifetimeYears: 15},
		sig.ID: {Severity: "low", DataLifetimeYears: 15},
	}}
	m := build(t, s, rules.General, rev, nil)
	for _, r := range m.Rows {
		switch r.ID {
		case kex.ID:
			// override wins over lifetime raise
			if r.Severity != rules.Medium {
				t.Errorf("kex with override = %s, want medium", r.Severity)
			}
		case sig.ID:
			if r.Severity != rules.Low {
				t.Errorf("sig = %s, want low", r.Severity)
			}
		}
	}
	// lifetime raise without override: one level, key-exchange only, max critical
	rev = &Review{Version: 1, Findings: map[string]ReviewEntry{
		kex.ID: {DataLifetimeYears: 15},
		sig.ID: {DataLifetimeYears: 15},
	}}
	m = build(t, s, rules.General, rev, nil)
	for _, r := range m.Rows {
		switch r.ID {
		case kex.ID:
			if want := raise(kex.Severity); r.Severity != want || want == kex.Severity && kex.Severity != rules.Critical {
				t.Errorf("kex raised = %s from %s", r.Severity, kex.Severity)
			}
		case sig.ID:
			if r.Severity != sig.Severity {
				t.Errorf("signature must not be raised: %s", r.Severity)
			}
		}
	}
	for in, want := range map[rules.Severity]rules.Severity{rules.Info: rules.Low, rules.Low: rules.Medium, rules.Medium: rules.High, rules.High: rules.Critical, rules.Critical: rules.Critical} {
		if got := raise(in); got != want {
			t.Errorf("raise(%s) = %s, want %s", in, got, want)
		}
	}
	// 9 years does not raise
	rev = &Review{Version: 1, Findings: map[string]ReviewEntry{kex.ID: {DataLifetimeYears: 9}}}
	m = build(t, s, rules.General, rev, nil)
	for _, r := range m.Rows {
		if r.ID == kex.ID && r.Severity != kex.Severity {
			t.Errorf("9 years raised to %s", r.Severity)
		}
	}
}

func TestReviewCNSACategoryOverride(t *testing.T) {
	s := scanOf(rsaSig)
	id := s.Findings[0].ID
	rev := &Review{Version: 1, Findings: map[string]ReviewEntry{id: {CNSACategory: "network"}}}
	m := build(t, s, rules.CNSA2, rev, nil)
	if r := m.Rows[0]; r.CNSACategory != "network" || !slices.Equal(r.FailsBy, []int{2030}) {
		t.Errorf("override not applied: %+v", r.Classification)
	}
	rev.Findings[id] = ReviewEntry{CNSACategory: "nope"}
	if _, err := Build(s, mustRules(t), rules.CNSA2, rev, nil); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("bad category err = %v", err)
	}
}

func TestReviewUnknownIDError(t *testing.T) {
	s := scanOf(rsaSig)
	rev := &Review{Version: 1, Findings: map[string]ReviewEntry{"zzzz": {Status: "confirmed"}, "aaaa": {Status: "confirmed"}}}
	_, err := Build(s, mustRules(t), rules.General, rev, nil)
	if err == nil || !strings.Contains(err.Error(), "aaaa, zzzz") {
		t.Fatalf("err = %v", err)
	}
}

func writeReview(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "review.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReviewAddedFindings(t *testing.T) {
	body := `{"version":1,"findings":{},"added":[
	  {"surface":"code","path":"svc/token.go","line":4,"algorithm":"RSA","keySize":2048,"use":"signature","evidence":"JWT RS256 via library default"},
	  {"surface":"code","path":"svc/token.go","line":9,"algorithm":"RSA","keySize":2048,"use":"signature","evidence":"JWT RS256 via library default"}]}`
	rev, err := LoadReview(writeReview(t, body))
	if err != nil {
		t.Fatal(err)
	}
	rev2, _ := LoadReview(writeReview(t, body))
	if len(rev.Added) != 2 {
		t.Fatal(rev.Added)
	}
	for i, f := range rev.Added {
		if f.Detector != "review.manual" || f.ID == "" || f.Control != "you" || f.ID != rev2.Added[i].ID {
			t.Errorf("added[%d] = %+v", i, f)
		}
	}
	if rev.Added[0].ID == rev.Added[1].ID {
		t.Error("colliding IDs")
	}
	m := build(t, scanOf(md5), rules.General, &rev, nil)
	n := 0
	for _, r := range m.Rows {
		if r.Detector == "review.manual" {
			n++
		}
	}
	if n != 2 || len(m.Rows) != 3 {
		t.Errorf("rows = %d, manual = %d", len(m.Rows), n)
	}
	// reviewing an added finding by its ID is allowed
	rev.Findings = map[string]ReviewEntry{rev.Added[0].ID: {Status: "false-positive"}}
	m = build(t, scanOf(md5), rules.General, &rev, nil)
	if len(m.FalsePositives) != 1 {
		t.Errorf("fp = %d", len(m.FalsePositives))
	}
}

func TestLoadReviewValidation(t *testing.T) {
	for name, body := range map[string]string{
		"version":       `{"version":2}`,
		"status":        `{"version":1,"findings":{"x":{"status":"maybe"}}}`,
		"severity":      `{"version":1,"findings":{"x":{"severity":"urgent"}}}`,
		"negative":      `{"version":1,"findings":{"x":{"dataLifetimeYears":-1}}}`,
		"surface":       `{"version":1,"added":[{"surface":"cloud","path":"p","algorithm":"RSA"}]}`,
		"no algorithm":  `{"version":1,"added":[{"surface":"code","path":"p"}]}`,
		"unknown field": `{"version":1,"bogus":1}`,
		"not json":      `nope`,
	} {
		if _, err := LoadReview(writeReview(t, body)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := LoadReview(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("missing file")
	}
	if _, err := LoadReview(writeReview(t, `{"version":1,"findings":{"x":{"status":""}}}`)); err != nil {
		t.Errorf("empty status ok: %v", err)
	}
}

func TestBaselineDelta(t *testing.T) {
	a := rsaSig2
	a.Evidence = "A"
	b := rsaSig
	c := md5
	baseScan := scanOf(a, b)
	baseScan.Scope = []string{"code:/srv/app"}
	cur := scanOf(b, c)
	cur.Scope = []string{"code:/srv/app"}
	m := build(t, cur, rules.General, nil, &baseScan)
	if !m.HasBaseline || len(m.Fixed) != 1 || m.Fixed[0].ID != baseScan.Findings[0].ID {
		t.Fatalf("fixed = %+v", m.Fixed)
	}
	for _, r := range m.Rows {
		want := "new"
		if r.Algorithm == "RSA" {
			want = "unchanged"
		}
		if r.Delta != want {
			t.Errorf("%s delta = %q, want %q", r.Algorithm, r.Delta, want)
		}
	}
	// empty baseline: Fixed non-nil? HasBaseline true, Fixed empty
	empty := scanOf()
	m = build(t, cur, rules.General, nil, &empty)
	if !m.HasBaseline || len(m.Fixed) != 0 || m.Rows[0].Delta != "new" {
		t.Errorf("empty baseline: %+v", m.Fixed)
	}
}

// TestBaselineFixedOnlyWhenRescanned: a baseline finding counts as fixed
// only when this scan looked again where it was found; otherwise it is "not
// rescanned".
func TestBaselineFixedOnlyWhenRescanned(t *testing.T) {
	codeA := rsaSig2 // src/a.py under /srv/app
	codeSkipped := md5
	codeSkipped.Path = "src/locked/c.py"
	otherRoot := rsaSig
	otherRoot.Path = "src/other.py"
	otherRoot.Attrs = map[string]string{"root": "/srv/other"}
	localGone := finding.Finding{Surface: "local", Path: "/home/u/.ssh/id_rsa", Algorithm: "RSA", KeySize: 2048,
		Use: "key-material", Control: "you", Detector: "local.ssh.private-key", Evidence: "-----BEGIN RSA PRIVATE KEY-----"}
	liveOK := rsaKex // a.example:443, reached now
	liveDown := pq   // moved to b.example:443 below, not reached now
	liveDown.Path = "b.example:443"
	base := scanOf(codeA, codeSkipped, otherRoot, localGone, liveOK, liveDown)
	base.Scope = []string{"code:/srv/app", "code:/srv/other", "local", "live:a.example:443", "live:b.example:443"}
	base.StartedAt = time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)

	cur := scanOf(rsaSig) // src/b.py: nothing from the baseline remains
	cur.Scope = []string{"code:/srv/app", "live:a.example:443", "live:b.example:443"}
	cur.Coverage = finding.Coverage{TargetsOK: []string{"a.example:443"}, Skipped: []finding.Skip{
		{Path: "src/locked", Reason: "unreadable"},
		{Path: "a.example:443", Reason: "not-detectable-v1"},
		{Path: "b.example:443", Reason: "timeout"},
	}}
	m := build(t, cur, rules.General, nil, &base)
	var fixed, not []string
	for _, f := range m.Fixed {
		fixed = append(fixed, f.Path)
	}
	for _, f := range m.NotRescanned {
		not = append(not, f.Path)
	}
	slices.Sort(fixed)
	slices.Sort(not)
	if want := []string{"a.example:443", "src/a.py"}; !slices.Equal(fixed, want) {
		t.Errorf("fixed = %v, want %v", fixed, want)
	}
	if want := []string{"/home/u/.ssh/id_rsa", "b.example:443", "src/locked/c.py", "src/other.py"}; !slices.Equal(not, want) {
		t.Errorf("not rescanned = %v, want %v", not, want)
	}
	if m.Baseline == nil || !m.Baseline.StartedAt.Equal(base.StartedAt) || !m.Baseline.ScopeDiffers ||
		!slices.Equal(m.Baseline.Scope, base.Scope) {
		t.Errorf("baseline info = %+v", m.Baseline)
	}
	same := cur
	same.Scope = []string{"live:b.example:443", "code:/srv/app", "live:a.example:443"}
	sameBase := base
	sameBase.Scope = slices.Clone(cur.Scope)
	if m := build(t, same, rules.General, nil, &sameBase); m.Baseline.ScopeDiffers {
		t.Error("same scope in another order reported as different")
	}
	if m := build(t, cur, rules.General, nil, nil); m.Baseline != nil || m.NotRescanned != nil {
		t.Error("no baseline: no baseline info")
	}
}

func TestProfileRerender(t *testing.T) {
	s := scanOf(pq, rsaKex, vendor, md5)
	find := func(m Model) Row {
		for _, r := range m.Rows {
			if r.Algorithm == "X25519MLKEM768" {
				return r
			}
		}
		t.Fatal("pq row missing")
		return Row{}
	}
	g := build(t, s, rules.General, nil, nil)
	c := build(t, s, rules.CNSA2, nil, nil)
	if !find(g).Passes || find(c).Passes {
		t.Errorf("passes general=%v cnsa2=%v", find(g).Passes, find(c).Passes)
	}
	for _, m := range []Model{g, c} {
		if _, ok := m.FailsBy[2027]; ok {
			t.Errorf("FailsBy has 2027: %v", m.FailsBy)
		}
	}
	if g.FailsBy[2030] == 0 || g.FailsBy[2035] == 0 {
		t.Errorf("general FailsBy = %v", g.FailsBy)
	}
	if g.Profile != rules.General || c.Profile != rules.CNSA2 {
		t.Error("profile")
	}
}

func TestVendorCountSeparate(t *testing.T) {
	caCert := finding.Finding{Surface: "live", Path: "a.example:443", Algorithm: "RSA", KeySize: 2048, Use: "certificate", Control: "ca", Detector: "live.tls.cert", Evidence: "CN=Intermediate"}
	s := scanOf(vendor, caCert, rsaSig)
	m := build(t, s, rules.General, nil, nil)
	if m.VendorCount != 2 {
		t.Errorf("VendorCount = %d", m.VendorCount)
	}
	total := 0
	for _, n := range m.Counts {
		total += n
	}
	if total != 3 {
		t.Errorf("counts must still include vendor rows: %v", m.Counts)
	}
}
func TestModelJSONShape(t *testing.T) {
	m := build(t, scanOf(rsaKex), rules.General, nil, nil)
	t.Logf("kex severity %s", m.Rows[0].Severity)
	b, err := json.Marshal(m.Rows[0])
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "surface", "algorithm", "severity", "passes", "quantumVulnerable", "weakToday", "failsBy", "cnsaCategory", "replacement", "sources", "note", "review"} {
		if _, ok := got[k]; !ok {
			t.Errorf("row JSON missing %q: %s", k, b)
		}
	}
	if _, ok := got["delta"]; ok {
		t.Error("delta should be omitted without a baseline")
	}
}

func TestLifetimeRaisesNonCriticalKeyExchange(t *testing.T) {
	s := scanOf(pq)
	base := build(t, s, rules.CNSA2, nil, nil).Rows[0]
	if base.Severity != rules.Medium {
		t.Fatalf("base severity %s", base.Severity)
	}
	rev := &Review{Version: 1, Findings: map[string]ReviewEntry{base.ID: {DataLifetimeYears: 10}}}
	if got := build(t, s, rules.CNSA2, rev, nil).Rows[0].Severity; got != rules.High {
		t.Errorf("raised = %s, want high", got)
	}
}

// TestBaselineUnreadableRootNotFixed: when the code root itself could not be
// read (skip path "."), no code finding counts as fixed; a codesigning
// identity whose certificate lookup failed is not fixed either.
func TestBaselineUnreadableRootNotFixed(t *testing.T) {
	sign := finding.Finding{Surface: "local", Path: "store:codesigning", Algorithm: "RSA", KeySize: 2048,
		Use: "signature", Control: "you", Detector: "local.keychain.codesign", Evidence: "code-signing identity: X",
		Attrs: map[string]string{"sha1": "ABC123"}}
	base := scanOf(rsaSig2, sign)
	base.Scope = []string{"code:/srv/app", "local"}
	cur := scanOf()
	cur.Scope = []string{"code:/srv/app", "local"}
	cur.Coverage = finding.Coverage{TargetsOK: []string{}, Skipped: []finding.Skip{
		{Path: ".", Reason: "unreadable"},
		{Path: "store:codesigning/ABC123", Reason: "unreadable"},
	}}
	m := build(t, cur, rules.General, nil, &base)
	if len(m.Fixed) != 0 || len(m.NotRescanned) != 2 {
		t.Fatalf("fixed=%d notRescanned=%d, want 0 and 2", len(m.Fixed), len(m.NotRescanned))
	}
}
