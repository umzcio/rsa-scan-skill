package local

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"rsascan/internal/finding"
	"rsascan/internal/rules"
)

func write(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
}

func pemOf(t *testing.T, b *pem.Block) []byte {
	t.Helper()
	return pem.EncodeToMemory(b)
}

type sshFixture struct {
	edPriv, rsaEncPriv, authorized []byte
}

func makeSSH(t *testing.T) sshFixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	eb, err := ssh.MarshalPrivateKeyWithPassphrase(rk, "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(pub)
	rp, _ := ssh.NewPublicKey(&rk.PublicKey)
	auth := string(ssh.MarshalAuthorizedKey(sp)) + string(ssh.MarshalAuthorizedKey(rp))
	return sshFixture{pemOf(t, b), pemOf(t, eb), []byte(auth)}
}

func find(fs []finding.Finding, detector string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Detector == detector {
			out = append(out, f)
		}
	}
	return out
}

func TestLocalSSHKeys(t *testing.T) {
	home := t.TempDir()
	fx := makeSSH(t)
	write(t, filepath.Join(home, ".ssh", "id_ed25519"), fx.edPriv, 0o600)
	write(t, filepath.Join(home, ".ssh", "id_rsa"), fx.rsaEncPriv, 0o600)
	write(t, filepath.Join(home, ".ssh", "authorized_keys"), fx.authorized, 0o600)
	write(t, filepath.Join(home, ".ssh", "known_hosts"), []byte("example.org "+strings.SplitN(string(fx.authorized), "\n", 2)[0]+"\n"), 0o600)
	fs, cov := Scan(Options{Home: home, SystemRoots: []string{}})
	if len(fs) != 5 {
		t.Fatalf("want 5 findings, got %d: %+v", len(fs), fs)
	}
	if cov.FilesRead != 4 || len(cov.Skipped) != 0 {
		t.Fatalf("coverage %+v", cov)
	}
	ed := find(fs, "local.ssh.private-key")
	if len(ed) != 2 {
		t.Fatalf("private keys: %+v", ed)
	}
	for _, f := range ed {
		if f.Surface != "local" || f.Control != "you" || f.ID == "" || !filepath.IsAbs(f.Path) {
			t.Errorf("bad finding %+v", f)
		}
		switch {
		case strings.HasSuffix(f.Path, "id_rsa"):
			if f.Algorithm != "RSA" || f.KeySize != 3072 || f.Attrs["encrypted"] != "true" {
				t.Errorf("encrypted rsa: %+v", f)
			}
		case strings.HasSuffix(f.Path, "id_ed25519"):
			if f.Algorithm != "EdDSA" || f.Attrs["encrypted"] != "" {
				t.Errorf("ed25519: %+v", f)
			}
		}
	}
	if a := find(fs, "local.ssh.authorized-keys"); len(a) != 2 || a[0].Algorithm != "EdDSA" || a[1].Algorithm != "RSA" || a[1].KeySize != 3072 ||
		a[0].Line != 1 || a[1].Line != 2 {
		t.Errorf("authorized_keys: %+v", a)
	}
	if k := find(fs, "local.ssh.known-hosts"); len(k) != 1 || k[0].Control != "you" {
		t.Errorf("known_hosts: %+v", k)
	} else if r, err := rules.Load(); err != nil {
		t.Fatal(err)
	} else if c := r.Classify(k[0], rules.General); c.Severity != rules.Low {
		t.Errorf("known_hosts severity = %q, want low", c.Severity)
	}
}

func TestLocalNeedsElevation(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix non-root")
	}
	home, sys := t.TempDir(), t.TempDir()
	fx := makeSSH(t)
	write(t, filepath.Join(sys, "ssh_host_ed25519_key"), fx.edPriv, 0o000)
	write(t, filepath.Join(home, ".ssh", "id_ed25519"), fx.edPriv, 0o000)
	write(t, filepath.Join(sys, "locked", "x.pem"), fx.edPriv, 0o600)
	write(t, filepath.Join(sys, "unclaimed"), fx.edPriv, 0o000)
	if err := os.Chmod(filepath.Join(sys, "locked"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(sys, "locked"), 0o755) })
	fs, cov := Scan(Options{Home: home, SystemRoots: []string{sys, filepath.Join(sys, "missing")}})
	if len(fs) != 0 {
		t.Fatalf("unexpected findings %+v", fs)
	}
	got := map[string]finding.SkipReason{}
	for _, s := range cov.Skipped {
		got[filepath.Base(s.Path)] = s.Reason
	}
	if len(cov.Skipped) != 4 || got["ssh_host_ed25519_key"] != "needs-elevation" || got["locked"] != "needs-elevation" ||
		got["unclaimed"] != "needs-elevation" || got["id_ed25519"] != "unreadable" {
		t.Fatalf("skips: %+v", cov.Skipped)
	}
}

func TestLocalExtraPaths(t *testing.T) {
	dir := t.TempDir()
	fx := makeSSH(t)
	write(t, filepath.Join(dir, "one", "a.pem"), fx.edPriv, 0o600)
	write(t, filepath.Join(dir, "one", "notes.txt"), []byte("hello"), 0o600)
	write(t, filepath.Join(dir, "one", "disguised"), fx.edPriv, 0o600)
	write(t, filepath.Join(dir, "single.key"), fx.rsaEncPriv, 0o600)
	write(t, filepath.Join(dir, "one", "big.pem"), make([]byte, maxFileSize+1), 0o600)
	if err := os.Symlink(filepath.Join(dir, "single.key"), filepath.Join(dir, "one", "link.key")); err != nil {
		t.Skip("no symlinks")
	}
	fs, cov := Scan(Options{Home: t.TempDir(), SystemRoots: []string{}, ExtraPaths: []string{
		filepath.Join(dir, "single.key"), filepath.Join(dir, "one"), filepath.Join(dir, "nope"),
	}})
	if len(fs) != 3 || cov.FilesRead != 3 {
		t.Fatalf("findings %d filesRead %d: %+v", len(fs), cov.FilesRead, fs)
	}
	reasons := map[string]string{}
	for _, s := range cov.Skipped {
		reasons[filepath.Base(s.Path)] = string(s.Reason) + "/" + s.Detail
	}
	want := map[string]string{
		"notes.txt": "type-not-claimed/", "big.pem": "too-large/", "link.key": "symlink/symlinks are not followed",
		"nope": "unreadable/not found",
	}
	for k, v := range want {
		if reasons[k] != v {
			t.Errorf("skip %s = %q want %q (all %v)", k, reasons[k], v, reasons)
		}
	}
}

func TestLocalDefaultRootsStaySilent(t *testing.T) {
	sys := t.TempDir()
	write(t, filepath.Join(sys, "notes.txt"), []byte("hello"), 0o644)
	write(t, filepath.Join(sys, "certs", "root.pem"), []byte("x"), 0o644)
	write(t, filepath.Join(sys, "a", "b", "c", "d", "e", "deep.pem"), []byte("-----BEGIN CERTIFICATE-----\n"), 0o644)
	write(t, filepath.Join(sys, "nginx", "nginx.conf"), []byte("ssl_protocols TLSv1 TLSv1.2;\nssl_ecdh_curve prime256v1;\n"), 0o644)
	write(t, filepath.Join(sys, "sshd_config"), []byte("KexAlgorithms curve25519-sha256\n"), 0o644)
	fs, cov, _ := scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, []string{filepath.ToSlash(filepath.Join(sys, "certs"))})
	for _, s := range cov.Skipped {
		if s.Reason == "type-not-claimed" || strings.Contains(s.Path, "certs") {
			t.Errorf("unexpected skip %+v", s)
		}
		if strings.Contains(s.Path, "deep.pem") {
			t.Errorf("depth limit not applied: %+v", s)
		}
	}
	deep := filepath.ToSlash(filepath.Join(sys, "a", "b", "c", "d", "e"))
	if !slices.Contains(cov.Skipped, finding.Skip{Path: deep, Reason: "excluded-dir", Detail: "depth limit"}) {
		t.Errorf("depth-limited directory not recorded: %+v", cov.Skipped)
	}
	if cov.FilesRead != 2 {
		t.Errorf("filesRead %d, want 2 (nginx.conf, sshd_config)", cov.FilesRead)
	}
	if len(find(fs, "local.config.nginx")) == 0 || len(find(fs, "local.config.sshd")) == 0 {
		t.Errorf("config detectors missing: %+v", fs)
	}
}

func TestLocalNoKeyBytes(t *testing.T) {
	home := t.TempDir()
	fx := makeSSH(t)
	write(t, filepath.Join(home, ".ssh", "id_ed25519"), fx.edPriv, 0o600)
	write(t, filepath.Join(home, ".ssh", "id_rsa"), fx.rsaEncPriv, 0o600)
	fs, cov := Scan(Options{Home: home, SystemRoots: []string{}})
	b, _ := json.Marshal(struct {
		F []finding.Finding
		C finding.Coverage
	}{fs, cov})
	for _, key := range [][]byte{fx.edPriv, fx.rsaEncPriv} {
		for _, l := range strings.Split(string(key), "\n") {
			if len(l) > 20 && !strings.HasPrefix(l, "-----") && strings.Contains(string(b), l) {
				t.Fatalf("key body line leaked: %q", l)
			}
		}
	}
	if len(fs) != 2 {
		t.Fatalf("findings: %+v", fs)
	}
}

func caBundle(t *testing.T, n int) []byte {
	t.Helper()
	var out []byte
	for i := 0; i < n; i++ {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: "Test CA " + strings.Repeat("x", i)},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return out
}

func TestLocalCABundleIsTrustStore(t *testing.T) {
	sys := t.TempDir()
	write(t, filepath.Join(sys, "bundle.pem"), caBundle(t, 10), 0o644)
	write(t, filepath.Join(sys, "few.pem"), caBundle(t, 9), 0o644)
	fs, _, _ := scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, nil)
	var bundle, few int
	for _, f := range fs {
		switch {
		case strings.HasSuffix(f.Path, "bundle.pem"):
			bundle++
			if f.Control != "vendor" || f.Detector != "local.truststore" {
				t.Errorf("bundle finding not vendor truststore: %+v", f)
			}
		case strings.HasSuffix(f.Path, "few.pem"):
			few++
			if f.Control != "you" || f.Detector != "local.key.certificate" {
				t.Errorf("small file finding changed: %+v", f)
			}
		}
	}
	if bundle != 10 || few != 9 {
		t.Fatalf("bundle %d few %d", bundle, few)
	}
}

func TestLocalRelativePathsBecomeAbsolute(t *testing.T) {
	dir := t.TempDir()
	fx := makeSSH(t)
	write(t, filepath.Join(dir, "certs", "a.pem"), fx.edPriv, 0o600)
	t.Chdir(dir)
	fs, _ := Scan(Options{Home: ".", SystemRoots: []string{}, ExtraPaths: []string{"./certs"}})
	if len(fs) != 1 || !filepath.IsAbs(fs[0].Path) {
		t.Fatalf("want one absolute path, got %+v", fs)
	}
}

func TestLocalClaimsSSHKnownHostsAndHAProxyCfg(t *testing.T) {
	sys := t.TempDir()
	fx := makeSSH(t)
	write(t, filepath.Join(sys, "ssh_known_hosts"), []byte("h "+strings.SplitN(string(fx.authorized), "\n", 2)[0]+"\n"), 0o644)
	write(t, filepath.Join(sys, "haproxy", "haproxy.cfg"), []byte("ssl-default-bind-curves P-256\n"), 0o644)
	fs, _, _ := scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, nil)
	if len(find(fs, "local.ssh.known-hosts")) != 1 || len(find(fs, "local.config.haproxy")) == 0 {
		t.Fatalf("not claimed: %+v", fs)
	}
}

func TestLinuxRootsUseLetsEncryptArchive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux roots")
	}
	roots := defaultSystemRoots()
	if !slices.Contains(roots, "/etc/letsencrypt/archive") || slices.Contains(roots, "/etc/letsencrypt/live") {
		t.Errorf("roots %v", roots)
	}
}

func TestStoreCertsFromPEMStream(t *testing.T) {
	s := &stores{}
	data := append(caBundle(t, 2), []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")...)
	s.certs("Example", data, "vendor", "local.truststore")
	if len(s.findings) != 2 || s.cov.FilesRead != 1 {
		t.Fatalf("findings %+v coverage %+v", s.findings, s.cov)
	}
	for _, f := range s.findings {
		if f.Path != "store:Example" || f.Surface != "local" || f.Line != 0 || f.Evidence != f.Attrs["subject"] || f.Evidence == "" {
			t.Errorf("bad finding %+v", f)
		}
	}
	if len(s.cov.Skipped) != 1 || s.cov.Skipped[0].Path != "store:Example" || s.cov.Skipped[0].Reason != "malformed" {
		t.Errorf("skips %+v", s.cov.Skipped)
	}
	finding.AssignIDs(s.findings)
	if s.findings[0].ID == s.findings[1].ID {
		t.Errorf("distinct certificates share an id")
	}
}

func TestScanSkipsStoresWhenRootsInjected(t *testing.T) {
	fs, cov := Scan(Options{Home: t.TempDir(), SystemRoots: []string{}})
	if len(fs) != 0 || cov.FilesRead != 0 {
		t.Fatalf("injected roots must not read OS stores: %+v %+v", fs, cov)
	}
}

func TestStoreCertsEvidenceCapped(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: strings.Repeat("Long Example Name ", 20)},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	tpl.Subject.Organization = []string{strings.Repeat("Example Org ", 20)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	fds, _ := storeCerts("Example", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if len(fds) != 1 {
		t.Fatalf("findings %+v", fds)
	}
	if n := len([]rune(fds[0].Evidence)); n == 0 || n > 200 || !strings.Contains(fds[0].Evidence, "Long Example Name") {
		t.Errorf("evidence (%d runes) %q", n, fds[0].Evidence)
	}
}

// TestLocalSSHDirectoryKeysShareSSHCategory: keys in an SSH directory are SSH
// keys, so a private key and its .pub land in the same cnsa2 category, and
// local config findings are categorized like their code counterparts.
func TestLocalSSHDirectoryKeysShareSSHCategory(t *testing.T) {
	home, sys, extra := t.TempDir(), t.TempDir(), t.TempDir()
	fx := makeSSH(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := pemOf(t, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	sp, _ := ssh.NewPublicKey(&rk.PublicKey)
	write(t, filepath.Join(home, ".ssh", "id_rsa"), rsaPEM, 0o600)
	write(t, filepath.Join(home, ".ssh", "id_rsa.pub"), ssh.MarshalAuthorizedKey(sp), 0o600)
	write(t, filepath.Join(sys, "ssh", "ssh_host_ed25519_key"), fx.edPriv, 0o600)
	write(t, filepath.Join(sys, "ssh", "sshd_config"), []byte("KexAlgorithms curve25519-sha256\n"), 0o644)
	write(t, filepath.Join(sys, "nginx", "nginx.conf"), []byte("ssl_ecdh_curve prime256v1;\n"), 0o644)
	write(t, filepath.Join(extra, "tls", "server.key"), rsaPEM, 0o600)
	fs, _ := Scan(Options{Home: home, SystemRoots: []string{sys}, ExtraPaths: []string{extra}})
	r, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"id_rsa": "local.ssh.private-key network", "id_rsa.pub": "local.ssh.public-key network",
		"ssh_host_ed25519_key": "local.ssh.private-key network", "sshd_config": "local.config.sshd network",
		"nginx.conf": "local.config.nginx web", "server.key": "local.key.private-key other",
	}
	got := map[string]string{}
	for _, f := range fs {
		got[filepath.Base(f.Path)] = f.Detector + " " + r.Classify(f, rules.CNSA2).CNSACategory
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
}

// TestLocalTrustDirScansAdminCerts: in a trust directory only the bundle
// itself is excluded; certificates placed there as regular files are read,
// and links are recorded, not followed.
func TestLocalTrustDirScansAdminCerts(t *testing.T) {
	sys := t.TempDir()
	certs := filepath.Join(sys, "certs")
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "internal.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(certs, "internal.pem"), pemOf(t, &pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	write(t, filepath.Join(certs, "ca-certificates.crt"), caBundle(t, 3), 0o644)
	if err := os.Symlink(filepath.Join(certs, "internal.pem"), filepath.Join(certs, "linked.pem")); err != nil {
		t.Skip("no symlinks")
	}
	fs, cov, _ := scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}},
		[]string{filepath.ToSlash(filepath.Join(certs, "ca-certificates.crt"))})
	if len(fs) != 1 || !strings.HasSuffix(fs[0].Path, "internal.pem") {
		t.Fatalf("findings %+v", fs)
	}
	if cov.FilesRead != 1 {
		t.Errorf("filesRead %d", cov.FilesRead)
	}
	if len(cov.Skipped) != 1 || cov.Skipped[0].Reason != "symlink" || !strings.HasSuffix(cov.Skipped[0].Path, "linked.pem") {
		t.Errorf("skips %+v", cov.Skipped)
	}
}

func TestLocalEncryptedKeyRecorded(t *testing.T) {
	extra := t.TempDir()
	write(t, filepath.Join(extra, "enc.key"), pemOf(t, &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("opaque")}), 0o600)
	fs, cov := Scan(Options{Home: t.TempDir(), SystemRoots: []string{}, ExtraPaths: []string{extra}})
	if len(fs) != 1 || len(cov.Skipped) != 1 || cov.Skipped[0].Reason != "encrypted" ||
		cov.Skipped[0].Path != filepath.ToSlash(filepath.Join(extra, "enc.key")) {
		t.Fatalf("findings %+v skips %+v", fs, cov.Skipped)
	}
}
