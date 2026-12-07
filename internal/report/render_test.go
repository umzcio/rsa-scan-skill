package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
	"rsascan/internal/rules"
)

var update = flag.Bool("update", false, "rewrite testdata/golden-model.json")

func render(t *testing.T, m Model) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, m); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

var dataRe = regexp.MustCompile(`(?s)<script id="data" type="application/json">(.*?)</script>`)

// dataJSON returns the embedded model JSON and the page with it cut out.
func dataJSON(t *testing.T, html string) (string, string) {
	t.Helper()
	ms := dataRe.FindAllStringSubmatchIndex(html, -1)
	if len(ms) != 1 {
		t.Fatalf("want exactly one #data script, got %d", len(ms))
	}
	m := ms[0]
	return html[m[2]:m[3]], html[:m[2]] + html[m[3]:]
}

func TestRenderNoExternalRequests(t *testing.T) {
	s := scanOf(rsaKex, rsaSig, md5, pq, vendor)
	out := render(t, build(t, s, rules.General, nil, nil))
	if regexp.MustCompile(`(?i)(src|href)\s*=\s*["']?\s*(https?:)?//`).MatchString(out) {
		t.Error("output has an external src/href")
	}
	for _, bad := range []string{"@import url(", "fetch(", "XMLHttpRequest", `<link rel="stylesheet" href=`, "<link"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
}

func TestRenderEscapesHostileData(t *testing.T) {
	hostile := finding.Finding{Surface: "live", Path: "evil.example:443", Algorithm: "RSA", KeySize: 2048,
		Use: "certificate", Control: "you", Detector: "live.tls.cert", Evidence: "<b>x</b>",
		Attrs: map[string]string{"subject": "</script><img src=x onerror=alert(1)>", "issuer": "CN=a&b"}}
	m := build(t, scanOf(hostile), rules.General, nil, nil)
	m.Scan.Host = "</script><script>alert(2)</script>"
	out := render(t, m)
	data, page := dataJSON(t, out)
	for _, bad := range []string{"</script><img", "<b>x</b>", "<img src=x", "alert(2)"} {
		if strings.Contains(page, bad) {
			t.Errorf("page outside #data contains %q", bad)
		}
	}
	for _, raw := range []string{"<", ">", "&"} {
		if strings.Contains(data, raw) {
			t.Errorf("#data JSON contains unescaped %q", raw)
		}
	}
	var back Model
	if err := json.Unmarshal([]byte(data), &back); err != nil {
		t.Fatal(err)
	}
	if back.Rows[0].Attrs["subject"] != hostile.Attrs["subject"] || back.Rows[0].Evidence != "<b>x</b>" {
		t.Errorf("hostile strings did not round-trip: %+v", back.Rows[0])
	}
}

// TestTemplateUsesNoHTMLSinks keeps every data string on the textContent path.
func TestTemplateUsesNoHTMLSinks(t *testing.T) {
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "srcdoc"} {
		if strings.Contains(templateHTML, bad) {
			t.Errorf("template.html contains %q", bad)
		}
	}
	if regexp.MustCompile(`(?i)\son[a-z]+\s*=`).MatchString(templateHTML) {
		t.Error("template.html has an inline event-handler attribute")
	}
}

func TestRenderGolden(t *testing.T) {
	const path = "testdata/golden-model.json"
	if *update {
		writeGolden(t, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m Model
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	data, _ := dataJSON(t, render(t, m))
	var got, want any
	if err := json.Unmarshal([]byte(data), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("#data JSON differs from %s\ngot:  %s", path, data)
	}
}

// writeGolden regenerates the golden model: a cnsa2 report with a baseline,
// a review and a vendor row. Its scan findings are already blanked (R27).
func writeGolden(t *testing.T, path string) {
	s := scanOf(rsaKex, rsaSig, md5, pq, vendor)
	s.Host, s.OS, s.Arch, s.Profile, s.RulesVersion = "build-01", "linux", "amd64", "cnsa2", "1"
	s.Scope = []string{"code:/srv/app", "local", "live:a.example:443"}
	s.StartedAt = time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	s.FinishedAt = s.StartedAt.Add(42 * time.Second)
	s.Coverage = finding.Coverage{FilesRead: 120, TargetsOK: []string{"a.example:443"},
		Skipped: []finding.Skip{{Path: "/etc/ssl/private", Reason: "needs-elevation"}, {Path: "node_modules", Reason: "excluded-dir"}}}
	gone := rsaKex
	gone.Path = "b.example:443"
	base := scanOf(rsaSig, rsaSig2, gone)
	base.Scope = []string{"code:/srv/app", "live:a.example:443", "live:b.example:443"}
	base.StartedAt = time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)
	rev := &Review{Version: 1, Findings: map[string]ReviewEntry{
		s.Findings[1].ID: {Status: "confirmed", Note: "Signing key for release artifacts"},
		s.Findings[2].ID: {Status: "false-positive", Reason: "Checksum only"},
	}}
	m := build(t, s, rules.CNSA2, rev, &base)
	m.GeneratedAt = s.FinishedAt
	m.Scan.Findings = nil
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRenderBlanksScanFindings(t *testing.T) {
	m := build(t, scanOf(rsaKex, rsaSig), rules.General, nil, nil)
	data, _ := dataJSON(t, render(t, m))
	var back Model
	if err := json.Unmarshal([]byte(data), &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Scan.Findings) != 0 || len(back.Rows) != 2 {
		t.Errorf("scan.findings=%d rows=%d", len(back.Scan.Findings), len(back.Rows))
	}
	if len(m.Scan.Findings) != 2 {
		t.Error("Render modified the caller's model")
	}
}

func TestRenderNoBrokenWording(t *testing.T) {
	if loc := regexp.MustCompile(`(?i)\bbroken\b`).FindStringIndex(templateHTML); loc != nil {
		t.Errorf("template.html says %q", templateHTML[loc[0]:loc[1]])
	}
	if strings.Contains(templateHTML, "2027") {
		t.Error("template.html mentions 2027; the procurement note text comes from the rules")
	}
}

func TestRenderLargeModel(t *testing.T) {
	fs := make([]finding.Finding, 5000)
	for i := range fs {
		f := rsaSig
		f.Path = fmt.Sprintf("src/pkg%03d/file%04d.py", i%250, i)
		f.Line = i%400 + 1
		f.Evidence = strings.Repeat("k", 180) + fmt.Sprint(i)
		f.Attrs = map[string]string{"library": "cryptography"}
		if i%5 == 0 {
			f.Control = "vendor"
		}
		fs[i] = f
	}
	m := build(t, scanOf(fs...), rules.General, nil, nil)
	start := time.Now()
	out := render(t, m)
	if d := time.Since(start); d > time.Second {
		t.Errorf("render took %v", d)
	}
	if len(out) > 15<<20 {
		t.Errorf("output is %d bytes", len(out))
	}
}

func TestRenderCSPAllowsOnlyTheAppScript(t *testing.T) {
	out := render(t, build(t, scanOf(rsaKex), rules.General, nil, nil))
	csp := regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]*)"`).FindStringSubmatch(out)
	if csp == nil || !strings.Contains(csp[1], "default-src 'none'") {
		t.Fatalf("missing or weak CSP: %v", csp)
	}
	app := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(out)
	if app == nil {
		t.Fatal("no app script")
	}
	sum := sha256.Sum256([]byte(app[1]))
	want := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(csp[1], want) {
		t.Errorf("CSP %q lacks %q", csp[1], want)
	}
}

// TestRenderCRLFTemplate: browsers hash the script after normalizing CRLF and
// CR to LF, so a CRLF checkout must still produce a hash the browser accepts.
func TestRenderCRLFTemplate(t *testing.T) {
	lf := strings.ReplaceAll(templateHTML, "\r\n", "\n")
	parts, err := splitPage(strings.ReplaceAll(lf, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	page := parts[0] + "{}" + parts[1]
	if strings.Contains(page, "\r") {
		t.Fatal("page keeps a CR")
	}
	app := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(lf)
	sum := sha256.Sum256([]byte(app[1]))
	if want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(page, want) {
		t.Errorf("CSP lacks the LF-normalized script hash %s", want)
	}
}

func TestRenderNoCarriageReturns(t *testing.T) {
	if out := render(t, build(t, scanOf(rsaKex), rules.General, nil, nil)); strings.Contains(out, "\r") {
		t.Error("rendered page contains a CR")
	}
}

// TestTemplateLookupsAreOwnOnly keeps data-keyed lookups off Object.prototype:
// constant tables are read through own(), and data-keyed collections are Map
// or Set, so a skip reason such as "constructor" cannot break rendering.
func TestTemplateLookupsAreOwnOnly(t *testing.T) {
	for _, re := range []string{`\b[A-Z][A-Z_]+\[`, `=\s*\{\s*\}`, `\sin\s+[A-Z][A-Z_]+\b`} {
		if loc := regexp.MustCompile(re).FindStringIndex(templateHTML); loc != nil {
			t.Errorf("template.html has %q; use own(), Map or Set", templateHTML[loc[0]:loc[1]])
		}
	}
}

// TestTemplateHasScriptFallback: if the script is blocked, the page says so
// instead of looking like an empty report.
func TestTemplateHasScriptFallback(t *testing.T) {
	if !strings.Contains(templateHTML, `id="nojs"`) || !strings.Contains(templateHTML, `$('nojs').hidden = true`) {
		t.Error("template.html lacks the visible no-script fallback the app hides")
	}
}

// TestTemplateAlgorithmUnknownIsInventoryOnly: rows with no algorithm
// (dependencies, encrypted keys, identities whose certificate was not found)
// are not counted "to migrate" and are not described as failing the profile.
func TestTemplateAlgorithmUnknownIsInventoryOnly(t *testing.T) {
	for _, want := range []string{
		"function algUnknown(r)",
		"return !it.r.passes && !algUnknown(it.r);",
		"Inventory only: the algorithm is unknown",
		"'Inventory only'",
	} {
		if !strings.Contains(templateHTML, want) {
			t.Errorf("template lacks %q", want)
		}
	}
}
