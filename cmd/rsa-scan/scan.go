package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"rsascan/internal/cbom"
	"rsascan/internal/code"
	"rsascan/internal/finding"
	"rsascan/internal/local"
	"rsascan/internal/rules"
)

const scanUsage = "usage: rsa-scan scan [--code <path>...] [--local] [--local-path <path>...] [--profile general|cnsa2] [--include-vendored] [-o <file>]\n" +
	"  give at least one of --code, --local or --local-path\n"

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func runScan(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var roots multiFlag
	fs.Var(&roots, "code", "directory or file to scan for cryptography (repeatable)")
	localScan := fs.Bool("local", false, "scan this machine: ~/.ssh, system key and config directories, OS certificate stores")
	var localPaths multiFlag
	fs.Var(&localPaths, "local-path", "extra file or directory for the local scan (repeatable; implies --local)")
	profile := fs.String("profile", "general", "rules profile: general or cnsa2")
	vendored := fs.Bool("include-vendored", false, "also scan vendored and dependency directories")
	out := fs.String("o", "", "output CBOM path (default ./rsa-scan-output/<date>/inventory.cbom.json)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "rsa-scan scan: unexpected argument %q\n%s", fs.Arg(0), scanUsage)
		return 2
	}
	doLocal := *localScan || len(localPaths) > 0
	if len(roots) == 0 && !doLocal {
		fmt.Fprintf(stderr, "rsa-scan scan: no surface given\n%s", scanUsage)
		return 2
	}
	p, err := rules.ParseProfile(*profile)
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
		return 2
	}
	r, err := rules.Load()
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
		return 1
	}
	host, _ := os.Hostname()
	scan := finding.Scan{
		ScannerVersion: Version, RulesVersion: r.Version, Profile: string(p), Host: host,
		OS: runtime.GOOS, Arch: runtime.GOARCH, StartedAt: time.Now().UTC(),
		Scope:    []string{},
		Findings: []finding.Finding{},
		Coverage: finding.Coverage{Skipped: []finding.Skip{}, TargetsOK: []string{}},
	}
	for _, root := range roots {
		abs, err := filepath.Abs(root)
		if err != nil {
			fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
			return 1
		}
		if _, err := os.Stat(abs); err != nil {
			fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
			return 1
		}
		fds, cov := code.Scan(abs, code.Options{IncludeVendored: *vendored})
		if len(roots) > 1 {
			for i := range fds {
				if fds[i].Attrs == nil {
					fds[i].Attrs = map[string]string{}
				}
				fds[i].Attrs["root"] = abs
			}
		}
		scan.Scope = append(scan.Scope, "code:"+abs)
		scan.Findings = append(scan.Findings, fds...)
		scan.Coverage.FilesRead += cov.FilesRead
		scan.Coverage.Skipped = append(scan.Coverage.Skipped, cov.Skipped...)
		scan.Coverage.TargetsOK = append(scan.Coverage.TargetsOK, cov.TargetsOK...)
	}
	if doLocal {
		fds, cov := local.Scan(local.Options{ExtraPaths: localPaths})
		scan.Scope = append(scan.Scope, "local")
		scan.Findings = append(scan.Findings, fds...)
		scan.Coverage.FilesRead += cov.FilesRead
		scan.Coverage.Skipped = append(scan.Coverage.Skipped, cov.Skipped...)
		scan.Coverage.TargetsOK = append(scan.Coverage.TargetsOK, cov.TargetsOK...)
	}
	finding.AssignIDs(scan.Findings)
	scan.FinishedAt = time.Now().UTC()

	path := *out
	if path == "" {
		path = filepath.Join("rsa-scan-output", scan.StartedAt.Local().Format("2006-01-02"), "inventory.cbom.json")
	}
	b, err := cbom.Marshal(scan)
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = os.WriteFile(path, b, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "%d findings · %d files read · %d skipped → %s\n",
		len(scan.Findings), scan.Coverage.FilesRead, len(scan.Coverage.Skipped), path)
	return 0
}
