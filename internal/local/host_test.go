package local

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"rsascan/internal/finding"
)

// fakeTools creates empty files standing in for the system programs and
// returns tools naming them. Programs not listed stay absent.
func fakeTools(t *testing.T, names ...string) hostTools {
	t.Helper()
	dir := t.TempDir()
	tools := hostTools{PolicyDir: filepath.Join(dir, "crypto-policies")}
	var in sshInstall
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.WriteFile(p, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		switch n {
		case "ssh":
			in.SSH = p
		case "sshd":
			in.SSHD = p
		case "openssl":
			tools.OpenSSL = []string{p}
		case "dpkg-query":
			tools.Dpkg = p
		case "rpm":
			tools.Rpm = p
		}
	}
	if in != (sshInstall{}) {
		tools.SSH = []sshInstall{in}
	}
	return tools
}

type toolReply struct {
	out, errOut string
	err         error
}

// fakeRun replaces runTool with canned replies keyed by the program's base
// name and its first argument, and records each call.
func fakeRun(t *testing.T, replies map[string]toolReply) *[]string {
	t.Helper()
	var calls []string
	old := runTool
	runTool = func(path string, args ...string) ([]byte, []byte, error) {
		key := filepath.Base(path) + " " + args[0]
		calls = append(calls, key)
		r, ok := replies[key]
		if !ok {
			return nil, nil, errors.New("unexpected call " + key)
		}
		return []byte(r.out), []byte(r.errOut), r.err
	}
	t.Cleanup(func() { runTool = old })
	return &calls
}

func byDetector(fds []finding.Finding, detector string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fds {
		if f.Detector == detector {
			out = append(out, f)
		}
	}
	return out
}

func one(t *testing.T, fds []finding.Finding, detector string) finding.Finding {
	t.Helper()
	got := byDetector(fds, detector)
	if len(got) != 1 {
		t.Fatalf("%s: %d findings, want 1: %+v", detector, len(got), fds)
	}
	return got[0]
}

func dep(t *testing.T, fds []finding.Finding, library string) finding.Finding {
	t.Helper()
	for _, f := range fds {
		if f.Use == "dependency" && f.Attrs["library"] == library {
			return f
		}
	}
	t.Fatalf("no %s dependency in %+v", library, fds)
	return finding.Finding{}
}

const pqKex = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256"

func TestHostBuiltInDefaults(t *testing.T) {
	tools := fakeTools(t, "ssh", "sshd", "openssl")
	fakeRun(t, map[string]toolReply{
		"ssh -V":          {errOut: "OpenSSH_9.9p1, OpenSSL 3.0.13 30 Jan 2024\n"},
		"ssh -G":          {out: "user root\nkexalgorithms " + pqKex + "\nhostname localhost\n"},
		"openssl version": {out: "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n"},
	})
	fds, skips := scanHost(tools, hostHints{})
	if len(skips) != 0 {
		t.Fatalf("skips: %+v", skips)
	}
	client := one(t, fds, "local.config.ssh-default")
	if client.Algorithm != "X25519MLKEM768" || client.Use != "key-exchange" || client.Control != "you" || client.Path != filepath.ToSlash(tools.SSH[0].SSH) {
		t.Errorf("client default: %+v", client)
	}
	if client.Attrs["source"] != "built-in" || client.Attrs["version"] != "9.9p1" || !strings.HasPrefix(client.Attrs["offered"], "mlkem768x25519-sha256,") {
		t.Errorf("client attrs: %+v", client.Attrs)
	}
	server := one(t, fds, "local.config.sshd-default")
	if server.Algorithm != "X25519MLKEM768" || server.Path != filepath.ToSlash(tools.SSH[0].SSHD) {
		t.Errorf("server default: %+v", server)
	}
	tls := one(t, fds, "local.config.tls-default")
	if tls.Algorithm != "X25519" || tls.Curve != "X25519" || tls.Attrs["version"] != "3.0.13" {
		t.Errorf("TLS default under OpenSSL 3.0: %+v", tls)
	}
	if d := dep(t, fds, "openssh"); d.Attrs["version"] != "9.9p1" || d.Attrs["pqCapable"] != "true" {
		t.Errorf("openssh: %+v", d)
	}
	if d := dep(t, fds, "openssl"); d.Attrs["version"] != "3.0.13" || d.Attrs["pqCapable"] != "false" {
		t.Errorf("openssl: %+v", d)
	}
	for _, f := range fds {
		if f.Surface != "local" || f.Evidence == "" || strings.Contains(f.Evidence, "9.9") || strings.Contains(f.Evidence, "3.0.13") {
			t.Errorf("surface or evidence (versions belong in attrs, so upgrades keep IDs): %+v", f)
		}
	}
}

// TestHostOpenSSL35Default: from 3.5 OpenSSL's default groups lead with the
// hybrid X25519MLKEM768.
func TestHostOpenSSL35Default(t *testing.T) {
	tools := fakeTools(t, "openssl")
	fakeRun(t, map[string]toolReply{"openssl version": {out: "OpenSSL 3.5.1 1 Jul 2025 (Library: OpenSSL 3.5.1 1 Jul 2025)\n"}})
	fds, _ := scanHost(tools, hostHints{})
	if tls := one(t, fds, "local.config.tls-default"); tls.Algorithm != "X25519MLKEM768" {
		t.Errorf("TLS default: %+v", tls)
	}
	if d := dep(t, fds, "openssl"); d.Attrs["pqCapable"] != "true" {
		t.Errorf("openssl: %+v", d)
	}
}

// TestHostClientUsesFirstServerOffersPQ: an SSH client negotiates its first
// algorithm the server also supports, while a server offers every algorithm
// in its list to clients that prefer it.
func TestHostClientUsesFirstServerOffersPQ(t *testing.T) {
	tools := fakeTools(t, "ssh", "sshd")
	fakeRun(t, map[string]toolReply{
		"ssh -V": {errOut: "OpenSSH_9.0p1\n"},
		"ssh -G": {out: "kexalgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com\n"},
	})
	fds, _ := scanHost(tools, hostHints{})
	if c := one(t, fds, "local.config.ssh-default"); c.Algorithm != "X25519" {
		t.Errorf("client: %+v", c)
	}
	if s := one(t, fds, "local.config.sshd-default"); s.Algorithm != "SNTRUP761X25519" {
		t.Errorf("server: %+v", s)
	}
}

// TestHostServerDefaultOnlyWhenUnconfigured: an explicit KexAlgorithms in
// sshd_config, or an sshd_config the scan could not read, means the built-in
// list is not known to apply.
func TestHostServerDefaultOnlyWhenUnconfigured(t *testing.T) {
	replies := map[string]toolReply{"ssh -V": {errOut: "OpenSSH_9.9p1\n"}, "ssh -G": {out: "kexalgorithms " + pqKex + "\n"}}
	for name, h := range map[string]hostHints{"configured": {serverKex: true}, "unreadable": {serverConfigGap: true}} {
		fakeRun(t, replies)
		fds, _ := scanHost(fakeTools(t, "ssh", "sshd"), h)
		if got := byDetector(fds, "local.config.sshd-default"); len(got) != 0 {
			t.Errorf("%s: server default reported: %+v", name, got)
		}
		one(t, fds, "local.config.ssh-default")
	}
	// No sshd installed: no server default either.
	fakeRun(t, replies)
	fds, _ := scanHost(fakeTools(t, "ssh"), hostHints{})
	if got := byDetector(fds, "local.config.sshd-default"); len(got) != 0 {
		t.Errorf("no sshd: server default reported: %+v", got)
	}
}

// TestHostCryptoPolicy: on RHEL-family systems the crypto policy back-ends
// set the effective lists, and the policy name is recorded.
func TestHostCryptoPolicy(t *testing.T) {
	tools := fakeTools(t, "ssh", "sshd", "openssl")
	back := filepath.Join(tools.PolicyDir, "back-ends")
	if err := os.MkdirAll(back, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(tools.PolicyDir, "config"): "# comment\nDEFAULT:PQ\n",
		// RHEL 8 writes the server policy as sshd options in a variable.
		filepath.Join(back, "opensshserver.config"): "CRYPTO_POLICY='-oCiphers=aes256-gcm@openssh.com -oKexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256 -oMACs=hmac-sha2-256'\n",
		filepath.Join(back, "openssh.config"):       "Ciphers aes256-gcm@openssh.com\nKexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n",
		filepath.Join(back, "opensslcnf.config"):    "CipherString = @SECLEVEL=2:kEECDH\n[openssl_init]\nGroups = *X25519MLKEM768/*X25519:secp256r1\n",
	}
	for p, s := range files {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	calls := fakeRun(t, map[string]toolReply{
		"ssh -V":          {errOut: "OpenSSH_8.0p1\n"},
		"openssl version": {out: "OpenSSL 3.0.7 1 Nov 2022 (Library: OpenSSL 3.0.7 1 Nov 2022)\n"},
	})
	fds, skips := scanHost(tools, hostHints{})
	if len(skips) != 0 {
		t.Fatalf("skips: %+v", skips)
	}
	for _, c := range *calls {
		if c == "ssh -G" {
			t.Error("ssh -G run although the crypto policy sets both lists")
		}
	}
	s := one(t, fds, "local.config.sshd-default")
	if s.Algorithm != "X25519" || s.Attrs["source"] != "crypto-policy" || s.Path != filepath.ToSlash(filepath.Join(back, "opensshserver.config")) {
		t.Errorf("server from policy: %+v", s)
	}
	if c := one(t, fds, "local.config.ssh-default"); c.Algorithm != "SNTRUP761X25519" {
		t.Errorf("client from policy: %+v", c)
	}
	if tls := one(t, fds, "local.config.tls-default"); tls.Algorithm != "X25519MLKEM768" || tls.Attrs["source"] != "crypto-policy" {
		t.Errorf("TLS from policy: %+v", tls)
	}
	p := one(t, fds, "local.config.crypto-policy")
	if p.Attrs["policy"] != "DEFAULT:PQ" || p.Use != "config" {
		t.Errorf("policy: %+v", p)
	}
}

func TestHostPackagesDpkg(t *testing.T) {
	tools := fakeTools(t, "dpkg-query", "rpm")
	calls := fakeRun(t, map[string]toolReply{
		"dpkg-query -W": {
			out: "libssl3t64\t3.5.1-1ubuntu1\tii \nopenssh-server\t1:8.9p1-3ubuntu0.10\tii \nlibssh-4\t0.9.6-2ubuntu0.22.04.3\tii \nlibnettle8\t3.7.3-1build2\tii \nlibkrb5-3\t1.19.2-2ubuntu0.4\tii \ngnupg\t2.2.27-3ubuntu2.1\tii \nlibssh2-1\t1.10.0-3\tii \nlibgnutls30\t3.8.3-1\trc \nliboqs7\t0.12.0-1\tii \nlibsodium23\t1.0.18-1\tii \n",
			err: &exec.ExitError{}, // dpkg-query exits 1 when one pattern matches nothing
		},
	})
	fds, skips := scanHost(tools, hostHints{})
	if len(skips) != 0 {
		t.Fatalf("skips: %+v", skips)
	}
	for _, c := range *calls {
		if strings.HasPrefix(c, "rpm") {
			t.Error("rpm queried on a dpkg system")
		}
	}
	if d := dep(t, fds, "openssl"); d.Attrs["package"] != "libssl3t64" || d.Attrs["version"] != "3.5.1-1ubuntu1" || d.Attrs["pqCapable"] != "true" || d.Path != "package:libssl3t64" {
		t.Errorf("libssl: %+v", d)
	}
	if d := dep(t, fds, "openssh"); d.Attrs["pqCapable"] != "true" {
		t.Errorf("openssh-server 8.9 (sntrup761 is in its default list, as ssh -G shows): %+v", d)
	}
	for _, lib := range []string{"libssh", "libssh2", "nettle", "krb5", "gnupg"} {
		dep(t, fds, lib)
	}
	if d := dep(t, fds, "liboqs"); d.Attrs["pqCapable"] != "true" {
		t.Errorf("liboqs: %+v", d)
	}
	if d := dep(t, fds, "libsodium"); d.Attrs["pqCapable"] != "" {
		t.Errorf("libsodium has no known post-quantum floor: %+v", d)
	}
	for _, f := range fds {
		if f.Attrs["package"] == "libgnutls30" {
			t.Errorf("removed package reported: %+v", f)
		}
	}
}

func TestHostPackagesRpm(t *testing.T) {
	tools := fakeTools(t, "rpm")
	fakeRun(t, map[string]toolReply{
		"rpm -q": {out: "package gnutls is not installed\nopenssl-libs\t3.2.2-6.el9\nopenssh-server\t8.4p1-5.el8\n", err: &exec.ExitError{}},
	})
	fds, skips := scanHost(tools, hostHints{})
	if len(skips) != 0 {
		t.Fatalf("skips: %+v", skips)
	}
	if d := dep(t, fds, "openssl"); d.Attrs["pqCapable"] != "false" || d.Attrs["version"] != "3.2.2-6.el9" {
		t.Errorf("openssl-libs: %+v", d)
	}
	if d := dep(t, fds, "openssh"); d.Attrs["pqCapable"] != "false" {
		t.Errorf("openssh 8.4: %+v", d)
	}
	if len(byDetector(fds, "local.dep.package")) != 2 {
		t.Errorf("want 2 packages: %+v", fds)
	}
}

// TestHostToolFailures: a program that times out or fails is a coverage gap,
// and what it would have reported is not guessed.
func TestHostToolFailures(t *testing.T) {
	tools := fakeTools(t, "ssh", "sshd", "openssl")
	fakeRun(t, map[string]toolReply{
		"ssh -V":          {errOut: "OpenSSH_9.9p1\n"},
		"ssh -G":          {err: errToolTimeout},
		"openssl version": {err: errors.New("exit status 127")},
	})
	fds, skips := scanHost(tools, hostHints{})
	if len(byDetector(fds, "local.config.ssh-default"))+len(byDetector(fds, "local.config.sshd-default"))+len(byDetector(fds, "local.config.tls-default")) != 0 {
		t.Errorf("defaults reported without their lists: %+v", fds)
	}
	// The version alone still gives the library and its post-quantum floor.
	if d := dep(t, fds, "openssh"); d.Attrs["pqCapable"] != "true" {
		t.Errorf("openssh: %+v", d)
	}
	want := map[string]finding.SkipReason{"tool:" + filepath.ToSlash(tools.SSH[0].SSH): "timeout", "tool:" + filepath.ToSlash(tools.OpenSSL[0]): "unreadable"}
	if len(skips) != len(want) {
		t.Fatalf("skips: %+v", skips)
	}
	for _, s := range skips {
		if want[s.Path] != s.Reason || !finding.ValidSkipReason(s.Reason) {
			t.Errorf("skip %+v, want reason %q", s, want[s.Path])
		}
	}
}

// TestHostObservedListBeatsVersion: some vendor builds (Win32-OpenSSH 9.5)
// ship no post-quantum key exchange despite their version.
func TestHostObservedListBeatsVersion(t *testing.T) {
	tools := fakeTools(t, "ssh")
	fakeRun(t, map[string]toolReply{
		"ssh -V": {errOut: "OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2\r\n"},
		"ssh -G": {out: "kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256\r\n"},
	})
	fds, _ := scanHost(tools, hostHints{})
	if d := dep(t, fds, "openssh"); d.Attrs["version"] != "9.5p1" || d.Attrs["pqCapable"] != "false" {
		t.Errorf("openssh: %+v", d)
	}
	if c := one(t, fds, "local.config.ssh-default"); c.Algorithm != "X25519" {
		t.Errorf("client: %+v", c)
	}
}

// TestHostLibreSSL: LibreSSL is recorded, but OpenSSL's default groups are
// not assumed for it.
func TestHostLibreSSL(t *testing.T) {
	tools := fakeTools(t, "openssl")
	fakeRun(t, map[string]toolReply{"openssl version": {out: "LibreSSL 3.3.6\n"}})
	fds, _ := scanHost(tools, hostHints{})
	if d := dep(t, fds, "libressl"); d.Attrs["version"] != "3.3.6" || d.Attrs["pqCapable"] != "" {
		t.Errorf("libressl: %+v", d)
	}
	if got := byDetector(fds, "local.config.tls-default"); len(got) != 0 {
		t.Errorf("TLS default assumed for LibreSSL: %+v", got)
	}
}

func TestHostNothingInstalled(t *testing.T) {
	calls := fakeRun(t, nil)
	fds, skips := scanHost(fakeTools(t), hostHints{})
	if len(fds)+len(skips)+len(*calls) != 0 {
		t.Errorf("findings %+v skips %+v calls %v", fds, skips, *calls)
	}
}

// TestHostToolOutputSanitized: tool output reaches findings only as
// recognized names and versions.
func TestHostToolOutputSanitized(t *testing.T) {
	tools := fakeTools(t, "ssh", "dpkg-query")
	fakeRun(t, map[string]toolReply{
		"ssh -V":        {errOut: "OpenSSH_9.9p1\x1b[31m\n"},
		"ssh -G":        {out: "kexalgorithms \x1b]0;evil\x07,curve25519-sha256\n"},
		"dpkg-query -W": {out: "openssl\t3.0.2\x1b[2J\tii \nlibssl3\t$(touch x)\tii \n"},
	})
	fds, _ := scanHost(tools, hostHints{})
	for _, f := range fds {
		for k, v := range f.Attrs {
			if strings.ContainsAny(v, "\x1b\x07$() ") {
				t.Errorf("%s attr %s=%q", f.Detector, k, v)
			}
		}
	}
}

// TestHostHintsFromFiles: the file scan tells the probe whether sshd's
// config sets KexAlgorithms or could not be read.
func TestHostHintsFromFiles(t *testing.T) {
	sys := t.TempDir()
	ssh := filepath.Join(sys, "ssh")
	if err := os.MkdirAll(filepath.Join(ssh, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(ssh, "sshd_config"), "Port 22\nInclude /etc/ssh/sshd_config.d/*.conf\n")
	_, _, h := scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, nil)
	if h.serverKex || h.serverConfigGap {
		t.Errorf("no directive: %+v", h)
	}
	write(filepath.Join(ssh, "sshd_config.d", "10-pq.conf"), "  kexalgorithms=-diffie-hellman-group14-sha256\n")
	_, _, h = scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, nil)
	if h.serverKex || h.serverKexMod != "-diffie-hellman-group14-sha256" {
		t.Errorf("removal list in sshd_config.d: %+v", h)
	}
	write(filepath.Join(ssh, "sshd_config.d", "20-full.conf"), "KexAlgorithms curve25519-sha256\n")
	_, _, h = scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, nil)
	if !h.serverKex {
		t.Errorf("full list in sshd_config.d missed: %+v", h)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return // permission bits do not block reads here
	}
	if err := os.Chmod(filepath.Join(ssh, "sshd_config"), 0); err != nil {
		t.Fatal(err)
	}
	_, _, h = scanFiles(Options{Home: t.TempDir(), SystemRoots: []string{sys}}, nil)
	if !h.serverConfigGap {
		t.Errorf("unreadable sshd_config not a gap: %+v", h)
	}
}

// TestHostRealTools runs the probe against this machine's own programs: no
// tool may fail, and each one present must yield its finding.
func TestHostRealTools(t *testing.T) {
	tools := defaultHostTools()
	fds, skips := scanHost(tools, hostHints{})
	if len(skips) != 0 {
		t.Fatalf("skips: %+v", skips)
	}
	for _, f := range fds {
		t.Logf("%s %s %s %v", f.Detector, f.Path, f.Algorithm, f.Attrs)
	}
	for _, in := range tools.SSH {
		if present(in.SSH) {
			if len(byDetector(fds, "local.config.ssh-default")) == 0 {
				t.Error("no ssh-default for " + in.SSH)
			}
			dep(t, fds, "openssh")
		}
	}
	if present(tools.Dpkg) || present(tools.Rpm) {
		if len(byDetector(fds, "local.dep.package")) == 0 {
			t.Error("no crypto library packages found")
		}
	}
}

const ossh10 = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org," +
	"ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"

// TestHostServerListFromSSHDT: where sshd -T works (root or administrator)
// its list is used as is.
func TestHostServerListFromSSHDT(t *testing.T) {
	fakeRun(t, map[string]toolReply{
		"ssh -V":  {errOut: "OpenSSH_10.0p2\n"},
		"ssh -G":  {out: "kexalgorithms " + ossh10 + "\n"},
		"sshd -T": {out: "port 22\nkexalgorithms sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp384\n"},
	})
	fds, _ := scanHost(fakeTools(t, "ssh", "sshd"), hostHints{serverKexMod: "-ecdh-sha2-nistp256"})
	s := one(t, fds, "local.config.sshd-default")
	if s.Attrs["source"] != "sshd -T" || s.Attrs["offered"] != "sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp384" || s.Attrs["modifier"] != "" || s.Algorithm != "SNTRUP761X25519" {
		t.Errorf("server: %+v", s)
	}
}

// TestHostServer10DropsFiniteFieldDH: from OpenSSH 10.0 the server's default
// list is the client's without diffie-hellman-*.
func TestHostServer10DropsFiniteFieldDH(t *testing.T) {
	for _, tc := range []struct{ version, want string }{
		{"10.0p2", "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521"},
		{"9.9p1", ossh10[:300][:strings.LastIndexByte(ossh10[:300], ',')]},
	} {
		fakeRun(t, map[string]toolReply{
			"ssh -V":  {errOut: "OpenSSH_" + tc.version + "\n"},
			"ssh -G":  {out: "kexalgorithms " + ossh10 + "\n"},
			"sshd -T": {errOut: "sshd: no hostkeys available -- exiting.\n", err: &exec.ExitError{}},
		})
		fds, skips := scanHost(fakeTools(t, "ssh", "sshd"), hostHints{})
		if len(skips) != 0 {
			t.Fatalf("skips: %+v", skips)
		}
		s := one(t, fds, "local.config.sshd-default")
		if s.Attrs["offered"] != tc.want || s.Attrs["source"] != "built-in" {
			t.Errorf("%s: offered %q", tc.version, s.Attrs["offered"])
		}
		if c := one(t, fds, "local.config.ssh-default"); !strings.Contains(c.Attrs["offered"], "diffie-hellman-group-exchange-sha256") {
			t.Errorf("%s: client lost DH: %+v", tc.version, c.Attrs)
		}
	}
}

// TestHostServerModifier: a KexAlgorithms starting with -, + or ^ changes the
// defaults rather than replacing them, so the server row stays, adjusted.
func TestHostServerModifier(t *testing.T) {
	const list = "sntrup761x25519-sha512,mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384"
	for _, tc := range []struct{ mod, offered, applied, alg string }{
		{"-diffie-hellman-group14-sha1,ecdh-sha2-nistp256", "sntrup761x25519-sha512,mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384", "-diffie-hellman-group14-sha1,ecdh-sha2-nistp256", "SNTRUP761X25519"},
		{"-sntrup761*,mlkem*", "curve25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384", "-sntrup761*,mlkem*", "X25519"},
		{"+diffie-hellman-group14-sha1,curve25519-sha256", list + ",diffie-hellman-group14-sha1", "+diffie-hellman-group14-sha1,curve25519-sha256", "SNTRUP761X25519"},
		{"^curve25519-sha256", "curve25519-sha256,sntrup761x25519-sha512,mlkem768x25519-sha256,ecdh-sha2-nistp256,ecdh-sha2-nistp384", "^curve25519-sha256", "SNTRUP761X25519"},
		{"-$(evil)", list, "", "SNTRUP761X25519"},
	} {
		fakeRun(t, map[string]toolReply{"ssh -V": {errOut: "OpenSSH_9.9p1\n"}, "ssh -G": {out: "kexalgorithms " + list + "\n"}})
		fds, _ := scanHost(fakeTools(t, "ssh", "sshd"), hostHints{serverKexMod: tc.mod})
		s := one(t, fds, "local.config.sshd-default")
		if s.Attrs["offered"] != tc.offered || s.Attrs["modifier"] != tc.applied || s.Algorithm != tc.alg {
			t.Errorf("%s: %+v %+v", tc.mod, s.Algorithm, s.Attrs)
		}
	}
}

// TestHostSeveralInstalls: each OpenSSH build gets its own rows, and a server
// installed without its client still gets a library row from sshd -V.
func TestHostSeveralInstalls(t *testing.T) {
	a, b := fakeTools(t, "ssh"), fakeTools(t, "sshd")
	fakeRun(t, map[string]toolReply{
		"ssh -V":  {errOut: "OpenSSH_10.6p2\n"},
		"ssh -G":  {out: "kexalgorithms " + ossh10 + "\n"},
		"sshd -V": {errOut: "unknown option -- V\nOpenSSH_for_Windows_8.6p1, LibreSSL 3.4.3\nusage: sshd [-46DdeiqTt]\n", err: &exec.ExitError{}},
		"sshd -T": {err: &exec.ExitError{}},
	})
	fds, skips := scanHost(hostTools{SSH: []sshInstall{a.SSH[0], b.SSH[0]}}, hostHints{})
	if len(skips) != 0 {
		t.Fatalf("skips: %+v", skips)
	}
	if c := one(t, fds, "local.config.ssh-default"); c.Path != filepath.ToSlash(a.SSH[0].SSH) {
		t.Errorf("client: %+v", c)
	}
	deps := byDetector(fds, "local.dep.openssh")
	if len(deps) != 2 || deps[1].Path != filepath.ToSlash(b.SSH[0].SSHD) || deps[1].Attrs["version"] != "8.6p1" || deps[1].Attrs["pqCapable"] != "true" {
		t.Errorf("deps: %+v", deps)
	}
	if got := byDetector(fds, "local.config.sshd-default"); len(got) != 0 {
		t.Errorf("server list guessed without its client's -G: %+v", got)
	}
}
