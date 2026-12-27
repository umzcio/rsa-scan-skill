package main

import (
	"context"
	"errors"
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
	"rsascan/internal/live"
	"rsascan/internal/local"
	"rsascan/internal/outfile"
	"rsascan/internal/rules"
)

const scanUsage = "usage: rsa-scan scan [--code <path>...] [--local] [--local-path <path>...] [--live <host[:port]>...] [--targets <file>] [--profile general|cnsa2] [--include-vendored] [-o <file>] [--force]\n" +
	"  give at least one of --code, --local, --local-path, --live or --targets\n"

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
	var liveTargets multiFlag
	fs.Var(&liveTargets, "live", "host, host:port, tls://host or ssh://host to probe (repeatable)")
	targetsFile := fs.String("targets", "", "file with one live target per line")
	profile := fs.String("profile", "general", "rules profile: general or cnsa2")
	vendored := fs.Bool("include-vendored", false, "also scan vendored and dependency directories")
	out := fs.String("o", "", "output CBOM path (default ./rsa-scan-output/<date>/inventory.cbom.json)")
	force := fs.Bool("force", false, "overwrite the output file if it exists")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "rsa-scan scan: unexpected argument %q\n%s", fs.Arg(0), scanUsage)
		return 2
	}
	doLocal := *localScan || len(localPaths) > 0
	var targets []live.Target
	for _, a := range liveTargets {
		t, err := live.ParseTarget(a)
		if err != nil {
			fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
			return 2
		}
		targets = append(targets, t)
	}
	if *targetsFile != "" {
		ts, err := readTargetsFile(*targetsFile)
		if err != nil {
			fmt.Fprintf(stderr, "rsa-scan scan: %v\n", err)
			return 2
		}
		targets = append(targets, ts...)
	}
	targets = live.Dedupe(targets)
	if len(roots) == 0 && !doLocal && len(targets) == 0 {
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
	started := time.Now().UTC()
	path := *out
	if path == "" {
		path = filepath.Join("rsa-scan-output", started.Local().Format("2006-01-02"), "inventory.cbom.json")
	}
	// Refuse before scanning: an earlier CBOM is often the baseline for this one.
	if _, err := os.Lstat(path); err == nil && !*force {
		fmt.Fprintf(stderr, "rsa-scan scan: %v\n", errOutputExists(path))
		return 1
	}
	// The output folder's companion files (findings.txt, review.json, …) are
	// written by the agent with plain shell writes, which follow symlinks. A
	// folder a scanned tree shipped for an upcoming date, holding links at
	// those names, would redirect those writes at files outside the tree, so
	// the default folder inside a scanned root must be one this run creates;
	// an admin-chosen -o folder that pre-exists gets a note instead, and the
	// skill tells the agent to pick a fresh folder unless the admin confirms
	// the folder is theirs.
	if fi, err := os.Lstat(filepath.Dir(path)); err == nil && fi.IsDir() {
		dir := filepath.Dir(path)
		absDir, absErr := filepath.Abs(dir)
		if *out == "" && absErr == nil {
			refused := false
			for _, root := range roots {
				if abs, err := filepath.Abs(root); err == nil && inTree(absDir, abs) {
					fmt.Fprintf(stderr, "rsa-scan scan: output folder %s already exists inside scanned root %s\n"+
						"  a scanned tree can plant it with symlinks at the companion file names;\n"+
						"  use -o to pick a folder outside the scanned tree\n", dir, abs)
					refused = true
					break
				}
			}
			if refused {
				return 1
			}
		}
		open := ""
		if private, err := outfile.Private(dir); err == nil && !private {
			open = ", and other accounts can list it (the files written are still owner-only)"
		}
		fmt.Fprintf(stderr, "rsa-scan scan: note: output folder %s already exists; it was not created by this run%s\n", dir, open)
	}
	host, _ := os.Hostname()
	scan := finding.Scan{
		ScannerVersion: Version, RulesVersion: r.Version, Profile: string(p), Host: host,
		OS: runtime.GOOS, Arch: runtime.GOARCH, StartedAt: started,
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
		// A limit that cut the code surface short is said out loud, with the
		// file responsible; coverage in the CBOM and report carries the rest.
		n, first := 0, ""
		for _, sk := range cov.Skipped {
			if sk.Reason == "match-limit" || sk.Reason == "timeout" {
				if n++; first == "" {
					first = sk.Path + " (" + sk.Detail + ")"
				}
			}
		}
		if n > 0 {
			fmt.Fprintf(stderr, "rsa-scan scan: warning: the inventory of %s is incomplete: %d files hit a scan limit, first %s; see coverage\n", abs, n, first)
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
	if len(targets) > 0 {
		addrs := make([]string, len(targets))
		for i, t := range targets {
			addrs[i] = t.Addr()
			scan.Scope = append(scan.Scope, "live:"+scopeName(t, targets))
		}
		fmt.Fprintf(stderr, "live targets: %s\n", strings.Join(addrs, ", "))
		fds, cov := live.Scan(context.Background(), targets, live.ProbeOptions{Profile: p, ClientVersion: Version})
		scan.Findings = append(scan.Findings, fds...)
		scan.Coverage.Skipped = append(scan.Coverage.Skipped, cov.Skipped...)
		scan.Coverage.TargetsOK = append(scan.Coverage.TargetsOK, cov.TargetsOK...)
	}
	finding.AssignIDs(scan.Findings)
	scan.FinishedAt = time.Now().UTC()

	b, err := cbom.Marshal(scan)
	if err == nil {
		if _, err = outfile.Dir(filepath.Dir(path)); err == nil {
			err = outfile.Write(path, b, *force)
		}
		if errors.Is(err, outfile.ErrExist) {
			err = errOutputExists(path)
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

func errOutputExists(path string) error {
	return fmt.Errorf("output exists: %s (use --force to overwrite)", path)
}

// inTree reports whether path is dir itself or lies under it.
func inTree(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func readTargetsFile(path string) ([]live.Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ts, err := live.ParseTargetsFile(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ts, nil
}

// scopeName is "host:port", or "proto://host:port" when another target shares
// the address with a different protocol.
func scopeName(t live.Target, all []live.Target) string {
	for _, o := range all {
		if o.Addr() == t.Addr() && o.Proto != t.Proto {
			return string(t.Proto) + "://" + t.Addr()
		}
	}
	return t.Addr()
}
