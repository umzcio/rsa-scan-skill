package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"rsascan/internal/cbom"
	"rsascan/internal/finding"
)

var testBin string

// TestMain builds the binary once; `go run` collapses child exit codes to 1.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "rsa-scan-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	name := "rsa-scan"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	testBin = filepath.Join(dir, name)
	if b, err := exec.Command("go", "build", "-o", testBin, ".").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n%s", err, b)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func goRun(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command(testBin, args...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), errb.String(), code
}

func TestVersionSubcommand(t *testing.T) {
	out, _, code := goRun(t, "version")
	if code != 0 || !strings.Contains(out, "rsa-scan dev") {
		t.Fatalf("code=%d stdout=%q", code, out)
	}
}

func TestUnknownSubcommand(t *testing.T) {
	_, errs, code := goRun(t, "bogus")
	if code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestScanCmdCode(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "-o", out)
	if code != 0 || !strings.Contains(errs, "findings") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s, err := cbom.Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Findings) < 1 || s.Profile != "general" || len(s.Scope) != 1 || !strings.HasPrefix(s.Scope[0], "code:") {
		t.Errorf("scan = %+v", s)
	}
	if _, ok := s.Findings[0].Attrs["root"]; ok {
		t.Errorf("single root should not set Attrs[root]")
	}
}

func TestScanCmdMultipleRoots(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "--code", "testdata/repo", "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, _ := os.ReadFile(out)
	s, err := cbom.Unmarshal(b)
	if err != nil || len(s.Scope) != 2 || len(s.Findings) < 2 {
		t.Fatalf("err=%v scan=%+v", err, s)
	}
	ids := map[string]bool{}
	for _, f := range s.Findings {
		if f.Attrs["root"] == "" || ids[f.ID] {
			t.Errorf("bad finding %+v", f)
		}
		ids[f.ID] = true
	}
}

func TestScanCmdRequiresSurface(t *testing.T) {
	_, errs, code := goRun(t, "scan")
	if code != 2 || !strings.Contains(errs, "usage") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestRulesSubcommand(t *testing.T) {
	out, errs, code := goRun(t, "rules", "--profile", "cnsa2")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	for _, want := range []string{
		"2026.12.1", "profile: cnsa2",
		"NIST IR 8547", "2026-10-27",
		"Immediate Actions to Push Toward Post-Quantum (PP-26-4956)", "2026-12-02",
		"web", "2033", "procurement note", "2027-01-01",
		"X25519MLKEM768", "SecP384r1MLKEM1024",
		"CNSA 1.0 interim if curve==P-384|P-521", "CNSA 1.0 interim if keySize>=3072",
		"LMS", "XMSS",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "broken") {
		t.Errorf("stdout says broken:\n%s", out)
	}

	out, _, code = goRun(t, "rules")
	if code != 0 || !strings.Contains(out, "profile: general") || strings.Contains(out, "procurement note") {
		t.Errorf("default profile: code=%d stdout=%q", code, out)
	}
}

func TestRulesSubcommandJSON(t *testing.T) {
	out, errs, code := goRun(t, "rules", "--json")
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	var v struct {
		Version    string
		Profile    string
		Sources    []struct{ ID, Title, Date string }
		Algorithms []struct {
			Name    string
			FailsBy []int
			Sources []struct{ Title, Date string }
		}
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if v.Version != "2026.12.1" || v.Profile != "general" || len(v.Sources) != 5 || len(v.Algorithms) == 0 {
		t.Errorf("got %+v", v)
	}
	if len(v.Algorithms[0].Sources) == 0 || v.Algorithms[0].Sources[0].Date == "" {
		t.Errorf("algorithm sources lack titles/dates: %+v", v.Algorithms[0])
	}
}

func TestRulesSubcommandBadProfile(t *testing.T) {
	_, errs, code := goRun(t, "rules", "--profile", "fips")
	if code != 2 || !strings.Contains(errs, "fips") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestScanCmdDefaultOutputPath(t *testing.T) {
	dir := t.TempDir()
	src, _ := filepath.Abs("testdata/repo")
	cmd := exec.Command(testBin, "scan", "--code", src)
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "rsa-scan-output", "????-??-??", "inventory.cbom.json"))
	if len(matches) != 1 {
		t.Fatalf("default output not found, got %v", matches)
	}
}

func TestScanCmdBadArgs(t *testing.T) {
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "--profile", "fips")
	if code != 2 || !strings.Contains(errs, "fips") {
		t.Errorf("bad profile: code=%d stderr=%q", code, errs)
	}
	_, errs, code = goRun(t, "scan", "--code", "testdata/does-not-exist", "-o", filepath.Join(t.TempDir(), "x.json"))
	if code != 1 || !strings.Contains(errs, "does-not-exist") {
		t.Errorf("missing path: code=%d stderr=%q", code, errs)
	}
	_, errs, code = goRun(t, "scan", "--code", "testdata/repo", "extra")
	if code != 2 || !strings.Contains(errs, "usage") {
		t.Errorf("positional: code=%d stderr=%q", code, errs)
	}
}

// runIsolated runs the binary with HOME pointing at an empty directory, so a
// local scan reads no real ~/.ssh.
func runIsolated(t *testing.T, args ...string) (string, int) {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(testBin, args...)
	cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home)
	var errb strings.Builder
	cmd.Stderr = &errb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return errb.String(), ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return errb.String(), 0
}

func readScan(t *testing.T, path string) finding.Scan {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := cbom.Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScanCmdLocal(t *testing.T) {
	out := filepath.Join(t.TempDir(), "x.json")
	errs, code := runIsolated(t, "scan", "--local", "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	s := readScan(t, out)
	if !slices.Contains(s.Scope, "local") {
		t.Errorf("scope %v lacks local", s.Scope)
	}
	stores := 0
	for _, f := range s.Findings {
		if strings.HasPrefix(f.Path, "store:") {
			stores++
		}
	}
	if s.Coverage.FilesRead == 0 && stores == 0 {
		t.Errorf("local scan read nothing: coverage %+v", s.Coverage)
	}
}

func TestScanCmdLocalPathWithCode(t *testing.T) {
	dir := t.TempDir()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "service.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "x.json")
	errs, code := runIsolated(t, "scan", "--code", "testdata/repo", "--local-path", keyPath, "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	s := readScan(t, out)
	if len(s.Scope) != 2 || !strings.HasPrefix(s.Scope[0], "code:") || s.Scope[1] != "local" {
		t.Fatalf("scope %v", s.Scope)
	}
	var codeN, keyN int
	ids := map[string]bool{}
	for _, f := range s.Findings {
		if ids[f.ID] || f.ID == "" {
			t.Errorf("duplicate or empty id %+v", f)
		}
		ids[f.ID] = true
		switch {
		case f.Surface == "code":
			codeN++
		case f.Surface == "local" && f.Path == filepath.ToSlash(keyPath):
			keyN++
			if f.Algorithm != "ECDSA" || f.Control != "you" {
				t.Errorf("local key finding %+v", f)
			}
		}
	}
	if codeN == 0 || keyN != 1 {
		t.Errorf("code findings %d, local-path findings %d", codeN, keyN)
	}
}

func TestScanCmdLiveAndCode(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", testTLSConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	addr := ln.Addr().String()
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "--live", addr, "--live", addr, "-o", out)
	if code != 0 || !strings.Contains(errs, "live targets: "+addr+"\n") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, _ := os.ReadFile(out)
	s, err := cbom.Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Scope) != 2 || !strings.HasPrefix(s.Scope[0], "code:") || s.Scope[1] != "live:"+addr {
		t.Errorf("scope = %v", s.Scope)
	}
	surfaces := map[finding.Surface]bool{}
	ids := map[string]bool{}
	for _, f := range s.Findings {
		surfaces[f.Surface] = true
		if ids[f.ID] {
			t.Errorf("duplicate id %q", f.ID)
		}
		ids[f.ID] = true
	}
	if !surfaces["code"] || !surfaces["live"] || len(s.Coverage.TargetsOK) != 1 {
		t.Errorf("surfaces=%v coverage=%+v", surfaces, s.Coverage)
	}
}

func TestScanCmdLiveInvalidTarget(t *testing.T) {
	_, errs, code := goRun(t, "scan", "--live", "ftp://x")
	if code != 2 || !strings.Contains(errs, "unsupported scheme") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestScanCmdLiveUnreachableExitsZero(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	targets := filepath.Join(t.TempDir(), "t.txt")
	os.WriteFile(targets, []byte("# c\nssh://"+addr+"\n"), 0o644)
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--targets", targets, "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, _ := os.ReadFile(out)
	s, err := cbom.Unmarshal(b)
	if err != nil || len(s.Coverage.TargetsOK) != 0 || len(s.Coverage.Skipped) != 1 || s.Coverage.Skipped[0].Reason != "refused" {
		t.Fatalf("err=%v coverage=%+v", err, s.Coverage)
	}
}

func testTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestScanCmdLiveScopeSameAddrTwoProtos(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	out := filepath.Join(t.TempDir(), "x.json")
	_, errs, code := goRun(t, "scan", "--live", "tls://"+addr, "--live", "ssh://"+addr, "-o", out)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	b, _ := os.ReadFile(out)
	s, err := cbom.Unmarshal(b)
	if err != nil || len(s.Scope) != 2 || s.Scope[0] != "live:tls://"+addr || s.Scope[1] != "live:ssh://"+addr {
		t.Fatalf("err=%v scope=%v", err, s.Scope)
	}
}

func TestScanCmdRefusesToOverwrite(t *testing.T) {
	out := filepath.Join(t.TempDir(), "inventory.cbom.json")
	if err := os.WriteFile(out, []byte("baseline"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, errs, code := goRun(t, "scan", "--code", "testdata/repo", "-o", out)
	if code != 1 || !strings.Contains(errs, "output exists: "+out+" (use --force to overwrite)") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
	if b, _ := os.ReadFile(out); string(b) != "baseline" {
		t.Fatalf("existing output was changed: %q", b)
	}

	_, errs, code = goRun(t, "scan", "--code", "testdata/repo", "--force", "-o", out)
	if code != 0 {
		t.Fatalf("--force: code=%d stderr=%q", code, errs)
	}
	if s := readScan(t, out); len(s.Findings) < 1 {
		t.Fatalf("--force did not write a scan: %+v", s)
	}
}

func TestScanCmdDefaultOutputPathRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	src, _ := filepath.Abs("testdata/repo")
	run := func() (string, int) {
		cmd := exec.Command(testBin, "scan", "--code", src)
		cmd.Dir = dir
		var errb strings.Builder
		cmd.Stderr = &errb
		err := cmd.Run()
		if ee, ok := err.(*exec.ExitError); ok {
			return errb.String(), ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return errb.String(), 0
	}
	if errs, code := run(); code != 0 {
		t.Fatalf("first scan: code=%d stderr=%q", code, errs)
	}
	errs, code := run()
	if code != 1 || !strings.Contains(errs, "output exists: ") || !strings.Contains(errs, "inventory.cbom.json (use --force to overwrite)") {
		t.Fatalf("second scan: code=%d stderr=%q", code, errs)
	}
}

func TestScanCmdRefusesPlantedOutputFolder(t *testing.T) {
	dir := t.TempDir()
	src := dir // the scanned root must contain the default output folder
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte("import rsa\nrsa.generate_private_key(65537, 2048)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, int) {
		cmd := exec.Command(testBin, args...)
		cmd.Dir = dir
		var errb strings.Builder
		cmd.Stderr = &errb
		err := cmd.Run()
		if ee, ok := err.(*exec.ExitError); ok {
			return errb.String(), ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return errb.String(), 0
	}
	// A "planted" output folder for today's date inside the scanned root: the
	// scan refuses and writes nothing into it.
	planted := filepath.Join(dir, "rsa-scan-output", time.Now().Format("2006-01-02"))
	if err := os.MkdirAll(planted, 0o700); err != nil {
		t.Fatal(err)
	}
	errs, code := run("scan", "--code", src)
	if code != 1 || !strings.Contains(errs, "already exists inside scanned root") {
		t.Fatalf("planted folder: code=%d stderr=%q", code, errs)
	}
	// The explicit -o path is the admin's choice: a note, not a refusal.
	out := filepath.Join(dir, "chosen", "inventory.cbom.json")
	if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
		t.Fatal(err)
	}
	errs, code = run("scan", "--code", src, "-o", out)
	if code != 0 || !strings.Contains(errs, "already exists; it was not created by this run") {
		t.Fatalf("-o existing folder: code=%d stderr=%q", code, errs)
	}
	// Without a pre-existing folder there is no note and no refusal.
	clean := t.TempDir()
	cmd := exec.Command(testBin, "scan", "--code", src)
	cmd.Dir = clean
	var errb strings.Builder
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("clean run: %v %q", err, errb.String())
	}
	if strings.Contains(errb.String(), "already exists") {
		t.Fatalf("clean run printed the note: %q", errb.String())
	}
}
