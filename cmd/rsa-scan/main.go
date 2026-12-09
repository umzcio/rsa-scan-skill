// Command rsa-scan inventories quantum-vulnerable cryptography.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"rsascan/internal/rules"
)

// Version is overridable with -ldflags "-X main.Version=...".
var Version = "dev"

// A plain go build of a git checkout records its commit: "dev+1896d8d", with
// "-dirty" when the tree had uncommitted changes.
func init() {
	if Version != "dev" {
		return
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if len(rev) < 7 {
		return
	}
	Version += "+" + rev[:7]
	if dirty {
		Version += "-dirty"
	}
}

const usage = "usage: rsa-scan <scan|report|rules|version> [flags]\n"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "rsa-scan %s\n", Version)
		return 0
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "scan":
		return runScan(args[1:], stderr)
	case "report":
		return runReport(args[1:], stderr)
	default:
		fmt.Fprintf(stderr, "rsa-scan: unknown subcommand %q\n%s", args[0], usage)
		return 2
	}
}

// ruleView is one algorithm rule as `rsa-scan rules` shows it under a profile.
type ruleView struct {
	Name              string            `json:"name"`
	Description       string            `json:"description"`
	QuantumVulnerable bool              `json:"quantumVulnerable"`
	WeakToday         []string          `json:"weakToday,omitempty"`
	Pass              bool              `json:"pass"`
	PassIf            []string          `json:"passIf,omitempty"`
	InterimIf         []string          `json:"interimIf,omitempty"` // cnsa2 only
	FailsBy           []int             `json:"failsBy,omitempty"`   // general only
	Replacement       map[string]string `json:"replacement,omitempty"`
	Sources           []rules.Source    `json:"sources"`
	SourcesIf         []condSourcesView `json:"sourcesIf,omitempty"`
}

type condSourcesView struct {
	When    string         `json:"when"`
	Sources []rules.Source `json:"sources"`
}

func runRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profile := fs.String("profile", "general", "rules profile: general or cnsa2")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	p, err := rules.ParseProfile(*profile)
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan rules: %v\n", err)
		return 2
	}
	r, err := rules.Load()
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan rules: %v\n", err)
		return 1
	}

	var views []ruleView
	for _, a := range r.Algorithms {
		pr := a.General
		if p == rules.CNSA2 {
			pr = a.CNSA2
		}
		v := ruleView{Name: a.Name, Description: a.Description, QuantumVulnerable: a.QuantumVulnerable,
			WeakToday: a.WeakToday, Pass: pr.Pass, PassIf: pr.PassIf, InterimIf: pr.InterimIf, FailsBy: pr.FailsBy,
			Replacement: a.Replacement[p]}
		for _, id := range a.Sources {
			v.Sources = append(v.Sources, *r.Source(id))
		}
		for _, es := range a.ExtraSources {
			cv := condSourcesView{When: es.When}
			for _, id := range es.Sources {
				cv.Sources = append(cv.Sources, *r.Source(id))
			}
			v.SourcesIf = append(v.SourcesIf, cv)
		}
		views = append(views, v)
	}

	if *asJSON {
		out := struct {
			Version    string               `json:"version"`
			Profile    rules.Profile        `json:"profile"`
			Sources    []rules.Source       `json:"sources"`
			CNSA2      *rules.CNSA2Table    `json:"cnsa2,omitempty"`
			Algorithms []ruleView           `json:"algorithms"`
			Severity   []rules.SeverityRule `json:"severity"`
		}{Version: r.Version, Profile: p, Sources: r.Sources, Algorithms: views, Severity: r.Severity}
		if p == rules.CNSA2 {
			out.CNSA2 = &r.CNSA2
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "rsa-scan rules: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "rsa-scan rules %s (profile: %s)\n\nSources:\n", r.Version, p)
	for _, s := range r.Sources {
		fmt.Fprintf(stdout, "  %-22s %s. %s, %s [%s]\n", s.ID, s.Title, s.Publisher, s.Date, s.Retrieved)
		fmt.Fprintf(stdout, "  %-22s %s\n", "", s.URL)
	}
	if p == rules.CNSA2 {
		fmt.Fprintf(stdout, "\nCNSA 2.0 categories (fails by = exclusively use by):\n")
		for _, c := range r.CNSA2.Categories {
			fmt.Fprintf(stdout, "  %-8s fails by %d  %s\n", c.ID, c.ExclusiveBy, c.Description)
		}
		n := r.CNSA2.ProcurementNote
		fmt.Fprintf(stdout, "\nCNSA 2.0 procurement note (%s, not counted against findings): %s\n", n.Date, n.Text)
	}
	fmt.Fprintf(stdout, "\nAlgorithms:\n")
	for _, v := range views {
		verdict := "does not pass"
		switch {
		case v.Pass:
			verdict = "passes"
		case len(v.PassIf) > 0:
			verdict = "passes if " + strings.Join(v.PassIf, " or ")
		}
		fmt.Fprintf(stdout, "  %s: %s", v.Name, verdict)
		if v.QuantumVulnerable {
			fmt.Fprint(stdout, "; quantum vulnerable")
		}
		if len(v.InterimIf) > 0 {
			fmt.Fprintf(stdout, "; CNSA 1.0 interim if %s", strings.Join(v.InterimIf, " or "))
		}
		switch {
		case slices.Contains(v.WeakToday, "always"):
			fmt.Fprint(stdout, "; weak today")
		case len(v.WeakToday) > 0:
			fmt.Fprintf(stdout, "; weak today if %s", strings.Join(v.WeakToday, " or "))
		}
		if len(v.FailsBy) > 0 {
			fmt.Fprintf(stdout, "; fails by %s", strings.Join(strings.Fields(strings.Trim(fmt.Sprint(v.FailsBy), "[]")), ", "))
		} else if p == rules.CNSA2 && !v.Pass {
			fmt.Fprint(stdout, "; fails by its category's date")
		}
		fmt.Fprintf(stdout, "\n    %s\n", v.Description)
		for _, k := range []string{"key-exchange", "default"} {
			if s, ok := v.Replacement[k]; ok {
				fmt.Fprintf(stdout, "    Replacement (%s): %s\n", k, s)
			}
		}
		for _, s := range v.Sources {
			fmt.Fprintf(stdout, "    Source: %s (%s)\n", s.Title, s.Date)
		}
		for _, cv := range v.SourcesIf {
			for _, s := range cv.Sources {
				fmt.Fprintf(stdout, "    Source if %s: %s (%s)\n", cv.When, s.Title, s.Date)
			}
		}
	}
	return 0
}
