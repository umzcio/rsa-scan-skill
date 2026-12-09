package local

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"rsascan/internal/code"
	"rsascan/internal/finding"
)

// The host probe reports what this machine does when nothing is configured:
// the key exchange OpenSSH and OpenSSL use by default (or the system crypto
// policy, where one sets them), and the crypto library versions installed.
// It runs only programs at fixed system paths, never one found on PATH, with
// no shell and a timeout, and reads only their version and algorithm lists.

// hostTools names the programs and policy directory the probe reads. An empty
// path means absent.
type hostTools struct {
	SSH       []sshInstall
	OpenSSL   []string
	Dpkg, Rpm string
	PolicyDir string // RHEL-family crypto policies
}

// sshInstall is one OpenSSH build. SSHD is set only for a server that reads
// the system's sshd configuration.
type sshInstall struct {
	SSH, SSHD string
}

func defaultHostTools() hostTools {
	if runtime.GOOS == "windows" {
		// Fixed install locations only, all writable by administrators alone:
		// the inbox OpenSSH capability, the Win32-OpenSSH MSI or zip, and the
		// ssh and openssl that Git for Windows puts first in Git Bash.
		var t hostTools
		if root := os.Getenv("SystemRoot"); root != "" {
			dir := filepath.Join(root, "System32", "OpenSSH")
			t.SSH = append(t.SSH, sshInstall{SSH: filepath.Join(dir, "ssh.exe"), SSHD: filepath.Join(dir, "sshd.exe")})
		}
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			for _, d := range []string{"OpenSSH-Win64", "OpenSSH"} {
				dir := filepath.Join(pf, d)
				t.SSH = append(t.SSH, sshInstall{SSH: filepath.Join(dir, "ssh.exe"), SSHD: filepath.Join(dir, "sshd.exe")})
			}
			t.SSH = append(t.SSH, sshInstall{SSH: filepath.Join(pf, "Git", "usr", "bin", "ssh.exe")})
			t.OpenSSL = []string{filepath.Join(pf, "Git", "mingw64", "bin", "openssl.exe"), filepath.Join(pf, "OpenSSL-Win64", "bin", "openssl.exe")}
		}
		return t
	}
	t := hostTools{SSH: []sshInstall{{SSH: "/usr/bin/ssh", SSHD: "/usr/sbin/sshd"}}, OpenSSL: []string{"/usr/bin/openssl"}}
	if runtime.GOOS == "linux" {
		t.Dpkg, t.Rpm, t.PolicyDir = "/usr/bin/dpkg-query", "/usr/bin/rpm", "/etc/crypto-policies"
	}
	return t
}

// hostHints is what the file scan learned about sshd's configuration.
type hostHints struct {
	serverKex       bool   // an sshd config file sets a full KexAlgorithms list
	serverKexMod    string // the first KexAlgorithms that adds (+, ^) or removes (-) defaults
	serverConfigGap bool   // an sshd config file could not be read
}

const toolTimeout = 10 * time.Second

var errToolTimeout = errors.New("timed out after " + toolTimeout.String())

// runTool runs a program directly (no shell) with stdin empty, a minimal
// environment and a timeout. Tests replace it.
var runTool = func(path string, args ...string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = time.Second
	if runtime.GOOS != "windows" {
		cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = errToolTimeout
	}
	return out.Bytes(), errb.Bytes(), err
}

var (
	safeNameRe   = regexp.MustCompile(`^[A-Za-z0-9@._+-]{1,80}$`)
	safeVerRe    = regexp.MustCompile(`^[0-9][A-Za-z0-9.:+~_-]{0,63}$`)
	sshVersionRe = regexp.MustCompile(`OpenSSH_(?:for_Windows_)?([0-9][0-9A-Za-z.]*)`)
	sslVersionRe = regexp.MustCompile(`^(OpenSSL|LibreSSL)\s+([0-9][0-9A-Za-z.]*)`)
	sslLibraryRe = regexp.MustCompile(`\(Library:\s*(OpenSSL|LibreSSL)\s+([0-9][0-9A-Za-z.]*)`)
	gKexRe       = regexp.MustCompile(`(?im)^kexalgorithms\s+(\S+)`)
	policyKexRe  = regexp.MustCompile(`(?im)(?:^|\s|-o)KexAlgorithms[\s=]+([^\s'"#]+)`)
	policyGrpRe  = regexp.MustCompile(`(?im)^\s*Groups\s*=\s*([^\s#]+)`)
	majorMinorRe = regexp.MustCompile(`^(?:[0-9]+:)?([0-9]+)\.([0-9]+)`)
)

type host struct {
	tools    hostTools
	findings []finding.Finding
	skips    []finding.Skip
}

// scanHost probes this machine's defaults and crypto library versions. IDs
// are not assigned.
func scanHost(t hostTools, hints hostHints) ([]finding.Finding, []finding.Skip) {
	h := &host{tools: t}
	for _, in := range t.SSH {
		h.openssh(in, hints)
	}
	for _, p := range t.OpenSSL {
		h.openssl(p)
	}
	h.packages()
	h.policy()
	return h.findings, h.skips
}

func present(path string) bool {
	if path == "" {
		return false
	}
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// run runs a tool and records a failure as a coverage gap. Exit statuses are
// not failures: rpm and dpkg-query exit non-zero when a package is missing.
func (h *host) run(path string, args ...string) ([]byte, []byte, bool) {
	out, errOut, err := runTool(path, args...)
	var exit *exec.ExitError
	switch {
	case err == nil, errors.As(err, &exit):
		return out, errOut, true
	case errors.Is(err, errToolTimeout):
		h.skip(path, "timeout", err.Error())
	default:
		h.skip(path, "unreadable", err.Error())
	}
	return nil, nil, false
}

func (h *host) skip(path string, reason finding.SkipReason, detail string) {
	h.skips = append(h.skips, finding.Skip{Path: "tool:" + filepath.ToSlash(path), Reason: reason, Detail: detail})
}

// readPolicy returns a crypto policy back-end file, or nil when there is none.
func (h *host) readPolicy(name string) ([]byte, string) {
	if h.tools.PolicyDir == "" {
		return nil, ""
	}
	p := filepath.Join(h.tools.PolicyDir, "back-ends", name)
	b, err := os.ReadFile(p) // a link into /usr/share/crypto-policies: root-owned
	if err != nil || len(b) > maxFileSize {
		return nil, ""
	}
	return b, p
}

// names splits an algorithm list and keeps the entries that look like names.
func names(list string, seps string) []string {
	var out []string
	for _, n := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(seps, r) }) {
		n = strings.TrimLeft(n, "*?+^")
		if safeNameRe.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

func (h *host) openssh(in sshInstall, hints hostHints) {
	hasSSH, hasSSHD := present(in.SSH), present(in.SSHD)
	if !hasSSH && !hasSSHD {
		return
	}
	versionFrom := in.SSH
	if !hasSSH {
		versionFrom = in.SSHD // sshd -V, or the usage text of one too old for -V
	}
	version := ""
	if out, errOut, ok := h.run(versionFrom, "-V"); ok {
		if m := sshVersionRe.FindSubmatch(append(errOut, out...)); m != nil {
			version = string(m[1])
		}
	}
	builtIn, triedBuiltIn := []string(nil), false
	compiled := func() []string {
		if hasSSH && !triedBuiltIn {
			triedBuiltIn = true
			// -F none: compiled-in defaults only, no config files (and so no
			// Match exec). No DNS lookups; -G never connects.
			if out, _, ok := h.run(in.SSH, "-G", "-F", "none", "-o", "CanonicalizeHostname=no", "localhost"); ok {
				if m := gKexRe.FindSubmatch(out); m != nil {
					builtIn = names(string(m[1]), ",")
				}
			}
		}
		return builtIn
	}
	pqCapable := ""
	if hasSSH {
		client, clientPath, clientSrc := []string(nil), filepath.ToSlash(in.SSH), "built-in"
		if b, p := h.readPolicy("openssh.config"); b != nil {
			if m := policyKexRe.FindSubmatch(b); m != nil {
				client, clientPath, clientSrc = names(string(m[1]), ","), filepath.ToSlash(p), "crypto-policy"
			}
		}
		if client == nil {
			client = compiled()
		}
		if len(client) > 0 {
			h.kexDefault("local.config.ssh-default", clientPath, "OpenSSH client key exchange default", client, true, clientSrc, version, "")
		}
		if clientSrc == "built-in" && len(client) > 0 {
			pqCapable = strconv.FormatBool(anyPQ(client))
		}
	}
	if pqCapable == "" && version != "" {
		pqCapable = atLeast(version, 8, 5) // a hybrid has been in the default list since 8.5
	}
	if version != "" {
		h.lib("openssh", version, filepath.ToSlash(versionFrom), "", pqCapable)
	}
	if hasSSHD && !hints.serverKex {
		h.serverDefault(in, hints, version, compiled)
	}
}

// serverDefault records the key exchange sshd offers when its configuration
// sets no full KexAlgorithms list.
func (h *host) serverDefault(in sshInstall, hints hostHints, version string, compiled func() []string) {
	path := filepath.ToSlash(in.SSHD)
	// sshd -T prints the configuration sshd would run with, the exact list.
	// It needs the host keys, so it works for root or an administrator only;
	// otherwise sshd exits with an error and the list is worked out below.
	if out, _, err := runTool(in.SSHD, "-T"); err == nil {
		if m := gKexRe.FindSubmatch(out); m != nil {
			if list := names(string(m[1]), ","); len(list) > 0 {
				h.kexDefault("local.config.sshd-default", path, "OpenSSH server key exchange default", list, false, "sshd -T", version, "")
				return
			}
		}
	}
	if hints.serverConfigGap {
		return // an unread config file may set the list
	}
	server, src := []string(nil), "built-in"
	if b, p := h.readPolicy("opensshserver.config"); b != nil {
		if m := policyKexRe.FindSubmatch(b); m != nil {
			server, path, src = names(string(m[1]), ","), filepath.ToSlash(p), "crypto-policy"
		}
	}
	if server == nil {
		server = compiled()
		if atLeast(version, 10, 0) == "true" {
			// From 10.0 sshd leaves finite-field Diffie-Hellman out of its
			// defaults; the client keeps it.
			server = slices.DeleteFunc(slices.Clone(server), func(n string) bool { return strings.HasPrefix(n, "diffie-hellman-") })
		}
	}
	mod := ""
	if len(server) > 0 && hints.serverKexMod != "" {
		server, mod = modifyKex(server, hints.serverKexMod)
	}
	if len(server) > 0 {
		h.kexDefault("local.config.sshd-default", path, "OpenSSH server key exchange default", server, false, src, version, mod)
	}
}

var kexPatternRe = regexp.MustCompile(`^[A-Za-z0-9@._+*?-]{1,80}$`)

// modifyKex applies an sshd_config KexAlgorithms that starts with "+"
// (append), "^" (prepend) or "-" (remove; wildcards allowed) to a default
// list, and returns the list and the modifier as applied.
func modifyKex(list []string, mod string) ([]string, string) {
	op, rest := mod[0], mod[1:]
	var pats []string
	for _, p := range strings.Split(rest, ",") {
		if kexPatternRe.MatchString(p) {
			pats = append(pats, p)
		}
	}
	if len(pats) == 0 {
		return list, ""
	}
	var out []string
	switch op {
	case '-':
		out = slices.DeleteFunc(slices.Clone(list), func(n string) bool {
			return slices.ContainsFunc(pats, func(p string) bool { ok, _ := path.Match(p, n); return ok })
		})
	case '+':
		out = slices.Clone(list)
		for _, p := range pats {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	case '^':
		out = slices.Clone(pats)
		for _, n := range list {
			if !slices.Contains(out, n) {
				out = append(out, n)
			}
		}
	default:
		return list, ""
	}
	return out, string(op) + strings.Join(pats, ",")
}

// kexDefault records the key exchange a default list leads to. A client
// negotiates its first algorithm the server also supports; a server offers
// its whole list, so it counts as post-quantum when any entry is.
func (h *host) kexDefault(detector, path, evidence string, list []string, client bool, source, version, modifier string) {
	pick := ""
	for _, n := range list {
		alg, _, _, ok := code.SSHKex(n)
		if !ok {
			continue
		}
		if pick == "" {
			pick = n
		}
		if client {
			break
		}
		if quantumSafe(alg) {
			pick = n
			break
		}
	}
	if pick == "" {
		return
	}
	alg, curve, size, _ := code.SSHKex(pick)
	h.add(finding.Finding{Path: path, Algorithm: alg, Curve: curve, KeySize: size, Use: "key-exchange", Detector: detector, Evidence: evidence},
		map[string]string{"setting": pick, "offered": capList(list), "source": source, "version": version, "modifier": modifier})
}

func quantumSafe(alg string) bool {
	return strings.Contains(alg, "MLKEM") || strings.HasPrefix(alg, "ML-KEM") || strings.HasPrefix(alg, "SNTRUP")
}

func anyPQ(list []string) bool {
	for _, n := range list {
		if alg, _, _, ok := code.SSHKex(n); ok && quantumSafe(alg) {
			return true
		}
	}
	return false
}

func capList(list []string) string {
	s := strings.Join(list, ",")
	if len(s) > 300 {
		s = s[:strings.LastIndexByte(s[:300], ',')]
	}
	return s
}

func (h *host) openssl(bin string) {
	if !present(bin) {
		return
	}
	out, _, ok := h.run(bin, "version")
	if !ok {
		return
	}
	line, _, _ := strings.Cut(string(out), "\n")
	m := sslLibraryRe.FindStringSubmatch(line) // the library in use, when the CLI names it
	if m == nil {
		m = sslVersionRe.FindStringSubmatch(line)
	}
	if m == nil {
		return
	}
	family, version := strings.ToLower(m[1]), m[2]
	path := filepath.ToSlash(bin)
	pq := ""
	if family == "openssl" {
		pq = atLeast(version, 3, 5)
	}
	h.lib(family, version, path, "", pq)

	groups, src := []string(nil), "built-in"
	if b, p := h.readPolicy("opensslcnf.config"); b != nil {
		if m := policyGrpRe.FindSubmatch(b); m != nil {
			groups, path, src = names(string(m[1]), ":,/"), filepath.ToSlash(p), "crypto-policy"
		}
	}
	if groups == nil {
		if family != "openssl" {
			return // LibreSSL's defaults are not modeled
		}
		// OpenSSL 3.5 leads its default groups with the hybrid X25519MLKEM768.
		groups = []string{"X25519", "secp256r1", "X448", "secp521r1", "secp384r1"}
		if pq == "true" {
			groups = append([]string{"X25519MLKEM768"}, groups...)
		}
	}
	pick := ""
	for _, g := range groups {
		alg, _, ok := code.TLSGroup(g)
		if !ok {
			continue
		}
		if pick == "" {
			pick = g
		}
		if quantumSafe(alg) {
			pick = g
			break
		}
	}
	if pick == "" {
		return
	}
	alg, curve, _ := code.TLSGroup(pick)
	h.add(finding.Finding{Path: path, Algorithm: alg, Curve: curve, Use: "key-exchange", Detector: "local.config.tls-default", Evidence: "OpenSSL TLS groups default"},
		map[string]string{"setting": pick, "offered": capList(groups), "source": src, "version": version})
}

// Packages queried, and the library each belongs to.
var (
	dpkgPatterns = []string{"openssl", "openssl-provider-*", "libssl*", "libgnutls*", "libnss3", "libgcrypt*", "libwolfssl*", "libbotan*", "libmbedtls*", "libmbedcrypto*", "libsodium*", "liboqs*",
		"libnettle*", "libhogweed*", "libssh-*", "libssh2-*", "libkrb5-*", "libk5crypto*", "gnupg", "gpg", "cryptsetup", "libcryptsetup*", "openssh-client", "openssh-server"}
	rpmPackages = []string{"openssl", "openssl-libs", "openssl-fips-provider", "gnutls", "nss", "libgcrypt", "wolfssl", "botan2", "botan3", "mbedtls", "libsodium", "liboqs",
		"nettle", "libssh", "libssh2", "krb5-libs", "gnupg2", "cryptsetup", "cryptsetup-libs", "openssh", "openssh-clients", "openssh-server"}
	libFamilies = []struct{ prefix, library string }{
		{"libssl", "openssl"}, {"openssl", "openssl"}, {"openssh", "openssh"}, {"libgnutls", "gnutls"}, {"gnutls", "gnutls"},
		{"libnss3", "nss"}, {"nss", "nss"}, {"libgcrypt", "libgcrypt"}, {"libwolfssl", "wolfssl"}, {"wolfssl", "wolfssl"},
		{"libbotan", "botan"}, {"botan", "botan"}, {"libmbed", "mbedtls"}, {"mbedtls", "mbedtls"}, {"libsodium", "libsodium"}, {"liboqs", "liboqs"},
		{"libnettle", "nettle"}, {"libhogweed", "nettle"}, {"nettle", "nettle"}, {"libssh2", "libssh2"}, {"libssh", "libssh"},
		{"libkrb5", "krb5"}, {"libk5crypto", "krb5"}, {"krb5", "krb5"}, {"gnupg", "gnupg"}, {"gpg", "gnupg"},
		{"libcryptsetup", "cryptsetup"}, {"cryptsetup", "cryptsetup"},
	}
)

func (h *host) packages() {
	var out []byte
	var ok bool
	switch {
	case present(h.tools.Dpkg):
		args := append([]string{"-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n"}, dpkgPatterns...)
		if out, _, ok = h.run(h.tools.Dpkg, args...); !ok {
			return
		}
	case present(h.tools.Rpm):
		args := append([]string{"-q", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"}, rpmPackages...)
		if out, _, ok = h.run(h.tools.Rpm, args...); !ok {
			return
		}
	default:
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(strings.TrimRight(sc.Text(), "\r"), "\t")
		if len(f) < 2 || (len(f) > 2 && !strings.HasPrefix(f[2], "ii")) {
			continue // "not installed" lines, and removed or half-installed packages
		}
		name, version := f[0], f[1]
		if !safeNameRe.MatchString(name) || !safeVerRe.MatchString(version) {
			continue
		}
		library := ""
		for _, fam := range libFamilies {
			if strings.HasPrefix(name, fam.prefix) {
				library = fam.library
				break
			}
		}
		if library == "" {
			continue
		}
		pq := ""
		switch library {
		case "openssl":
			pq = atLeast(version, 3, 5)
		case "openssh":
			pq = atLeast(version, 8, 5)
		case "liboqs":
			pq = "true"
		}
		h.lib(library, version, "package:"+name, name, pq)
	}
}

// policy records the system crypto policy's name.
func (h *host) policy() {
	if h.tools.PolicyDir == "" {
		return
	}
	p := filepath.Join(h.tools.PolicyDir, "config")
	b, err := os.ReadFile(p)
	if err != nil || len(b) > maxFileSize {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		if safeNameRe.MatchString(strings.ReplaceAll(l, ":", "+")) {
			h.add(finding.Finding{Path: filepath.ToSlash(p), Use: "config", Detector: "local.config.crypto-policy", Evidence: "system crypto policy"},
				map[string]string{"policy": l})
		}
		return
	}
}

// lib records an installed crypto library. The version is an attribute, not
// evidence, so an upgrade keeps the finding's ID.
func (h *host) lib(library, version, path, pkg, pqCapable string) {
	if !safeVerRe.MatchString(version) {
		return
	}
	attrs := map[string]string{"library": library, "version": version}
	detector := "local.dep." + library
	if pkg != "" {
		attrs["package"], detector = pkg, "local.dep.package"
	}
	if pqCapable != "" {
		attrs["pqCapable"] = pqCapable
	}
	ev := library
	if pkg != "" {
		ev = pkg
	}
	h.add(finding.Finding{Path: path, Use: "dependency", Detector: detector, Evidence: ev}, attrs)
}

func (h *host) add(f finding.Finding, attrs map[string]string) {
	f.Surface, f.Control = "local", "you"
	f.Attrs = map[string]string{}
	for k, v := range attrs {
		if v != "" {
			f.Attrs[k] = v
		}
	}
	h.findings = append(h.findings, f)
}

// atLeast reports "true" or "false" for version >= major.minor (an epoch
// such as "1:" is ignored), or "" when the version does not parse.
func atLeast(version string, major, minor int) string {
	m := majorMinorRe.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return strconv.FormatBool(a > major || (a == major && b >= minor))
}
