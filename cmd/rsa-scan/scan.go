package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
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
		if err = os.MkdirAll(filepath.Dir(path), 0o755); err == nil {
			err = writeOutput(path, b, *force)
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

// outputMode is the mode of every file rsa-scan writes: inventories and
// reports list key locations, fingerprints, hosts and paths, so only the
// owner may read them until they have been reviewed for sharing.
const outputMode = 0o600

// writePrivate writes b to path with outputMode, also narrowing the mode of a
// file it replaces.
func writePrivate(path string, b []byte) error {
	// Narrow an existing file's mode before writing, so the new contents are
	// never readable under the old, wider mode.
	if err := os.Chmod(path, outputMode); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.WriteFile(path, b, outputMode)
}

// writeOutput writes b to path. Without force it never replaces an existing
// file, even one created while the scan ran.
func writeOutput(path string, b []byte, force bool) error {
	if force {
		return writePrivate(path, b)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputMode)
	if errors.Is(err, os.ErrExist) {
		return errOutputExists(path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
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
