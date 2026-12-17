package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"rsascan/internal/cbom"
	"rsascan/internal/finding"
	"rsascan/internal/outfile"
	"rsascan/internal/report"
	"rsascan/internal/rules"
)

const reportUsage = "usage: rsa-scan report <inventory.cbom.json> [--review <review.json>] [--baseline <old.cbom.json>] [--profile general|cnsa2] [-o <report.html>]\n"

func runReport(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reviewPath := fs.String("review", "", "review sidecar to apply (see docs/review-format.md)")
	baselinePath := fs.String("baseline", "", "earlier CBOM to compare against")
	profile := fs.String("profile", "", "rules profile: general or cnsa2 (default: the profile the CBOM was scanned with)")
	out := fs.String("o", "", "output HTML path (default: report.html next to the CBOM)")

	// The CBOM path may come before, between or after the flags.
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != 1 {
		fmt.Fprintf(stderr, "rsa-scan report: want exactly one CBOM file, got %d\n%s", len(pos), reportUsage)
		return 2
	}
	in := pos[0]
	if *profile != "" {
		if _, err := rules.ParseProfile(*profile); err != nil {
			fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
			return 2
		}
	}

	scan, err := readCBOM(in)
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
		return 1
	}
	pname := *profile
	if pname == "" {
		pname = scan.Profile
	}
	if pname == "" {
		pname = string(rules.General)
	}
	p, err := rules.ParseProfile(pname)
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan report: %s: recorded %v\n", in, err)
		return 1
	}
	var rev *report.Review
	if *reviewPath != "" {
		r, err := report.LoadReview(*reviewPath)
		if err != nil {
			fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
			return 1
		}
		rev = &r
	}
	var base *finding.Scan
	if *baselinePath != "" {
		b, err := readCBOM(*baselinePath)
		if err != nil {
			fmt.Fprintf(stderr, "rsa-scan report: baseline: %v\n", err)
			return 1
		}
		base = &b
	}
	r, err := rules.Load()
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
		return 1
	}
	m, err := report.Build(scan, r, p, rev, base)
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
		return 1
	}

	var buf bytes.Buffer
	if err := report.Render(&buf, m); err != nil {
		fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
		return 1
	}
	path := *out
	if path == "" {
		path = filepath.Join(filepath.Dir(in), "report.html")
	}
	if _, err = outfile.Dir(filepath.Dir(path)); err == nil {
		err = outfile.Write(path, buf.Bytes(), true)
	}
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan report: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "%s (%d vendor-controlled) · %s · profile %s → %s\n",
		count(len(m.Rows), "finding"), m.VendorCount, count(len(m.FalsePositives), "false positive"), p, path)
	return 0
}

// count formats n with noun, adding "s" unless n is 1.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func readCBOM(path string) (finding.Scan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return finding.Scan{}, err
	}
	s, err := cbom.Unmarshal(b)
	if err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}
