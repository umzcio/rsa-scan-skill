package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"rsascan/internal/cbom"
	"rsascan/internal/code"
	"rsascan/internal/finding"
	"rsascan/internal/report"
	"rsascan/internal/rules"
)

func readScan(t *testing.T, path string) finding.Scan {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := cbom.Unmarshal(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return s
}

func ids(s finding.Scan) []string {
	var out []string
	for _, f := range s.Findings {
		out = append(out, f.ID)
	}
	slices.Sort(out)
	return out
}

// TestDemoRenders builds and renders the committed demo inventory with its
// review and baseline, as the README's first quick-start command does.
func TestDemoRenders(t *testing.T) {
	demo := readScan(t, "../demo.cbom.json")
	base := readScan(t, "../demo-baseline.cbom.json")
	rev, err := report.LoadReview("../review.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	if demo.Host != "demo-host" || base.Host != "demo-host" {
		t.Errorf("hosts %q, %q; want demo-host", demo.Host, base.Host)
	}
	for _, p := range []rules.Profile{rules.General, rules.CNSA2} {
		m, err := report.Build(demo, r, p, &rev, &base)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if len(m.FalsePositives) != 1 || len(m.Fixed) != 2 || !m.HasBaseline {
			t.Errorf("%s: false positives %d, fixed %d, baseline %v; want 1, 2, true",
				p, len(m.FalsePositives), len(m.Fixed), m.HasBaseline)
		}
		var buf bytes.Buffer
		if err := report.Render(&buf, m); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if !strings.Contains(buf.String(), "demo-host") {
			t.Errorf("%s: rendered report lacks the demo host", p)
		}
	}
}

// TestDemoMatchesApp regenerates the demo from a fresh scan of docs/demo/app
// and checks it has exactly the committed findings, so the committed CBOMs
// stay reproducible from the committed tree and generator.
func TestDemoMatchesApp(t *testing.T) {
	fds, cov := code.Scan("../app", code.Options{})
	demo, base := Build(finding.Scan{Findings: fds, Coverage: cov})
	for _, c := range []struct {
		path string
		got  finding.Scan
	}{{"../demo.cbom.json", demo}, {"../demo-baseline.cbom.json", base}} {
		want := readScan(t, c.path)
		if g, w := ids(c.got), ids(want); !slices.Equal(g, w) {
			t.Errorf("%s: regenerated IDs differ from the committed file\n got %v\nwant %v", c.path, g, w)
		}
	}
}
