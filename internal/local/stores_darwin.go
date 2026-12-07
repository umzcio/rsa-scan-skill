//go:build darwin

package local

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"rsascan/internal/finding"
)

const (
	securityPath    = "/usr/bin/security"
	securityTimeout = 10 * time.Second

	systemKeychain = "/Library/Keychains/System.keychain"
	rootsKeychain  = "/System/Library/Keychains/SystemRootCertificates.keychain"
)

var errSecurityTimeout = errors.New("security timed out after " + securityTimeout.String())

// runSecurity runs the security tool directly (no shell) with a timeout and
// returns its stdout and stderr. Tests replace it with canned output.
var runSecurity = func(args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), securityTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityPath, args...)
	cmd.WaitDelay = time.Second // do not hang on pipes a killed child left open
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = errSecurityTimeout
	}
	return out.Bytes(), errb.String(), err
}

// invokingUserKeychain returns the login keychain of the user who ran
// rsa-scan through sudo, or "" when not running elevated through sudo.
// Tests replace it.
var invokingUserKeychain = func() string {
	return sudoUserKeychain(os.Geteuid(), os.Getenv("SUDO_USER"), user.Lookup,
		func(p string) bool { _, err := os.Stat(p); return err == nil })
}

// sudoUserKeychain finds the login keychain of sudoUser when running as root
// (euid 0) through sudo: under sudo the user keychain search list is root's,
// so the invoking user's keychain has to be named explicitly.
func sudoUserKeychain(euid int, sudoUser string, lookup func(string) (*user.User, error), exists func(string) bool) string {
	if euid != 0 || sudoUser == "" || sudoUser == "root" {
		return ""
	}
	u, err := lookup(sudoUser)
	if err != nil || u.HomeDir == "" {
		return ""
	}
	for _, name := range []string{"login.keychain-db", "login.keychain"} {
		if p := filepath.Join(u.HomeDir, "Library", "Keychains", name); exists(p) {
			return p
		}
	}
	return ""
}

// scanStores reads the user's keychains and the System keychain (control
// you), the system trust roots (vendor) and the code-signing identities.
// Elevated through sudo, the user keychain is the invoking user's login
// keychain, and identity lookups name it (and the System keychain) instead
// of relying on root's search list.
func scanStores(Options) ([]finding.Finding, finding.Coverage) {
	s := &stores{}
	var keychains, search []string
	if kc := invokingUserKeychain(); kc != "" {
		keychains = []string{kc}
		search = []string{kc, systemKeychain}
	} else {
		keychains = userKeychains(s)
	}
	if !containsPath(keychains, systemKeychain) {
		keychains = append(keychains, systemKeychain)
	}
	for _, kc := range keychains {
		keychain(s, kc, "you", "local.store.certificate")
	}
	keychain(s, rootsKeychain, "vendor", "local.truststore")
	codesignIdentities(s, search)
	return s.findings, s.cov
}

func containsPath(list []string, p string) bool {
	for _, l := range list {
		if filepath.Clean(l) == p {
			return true
		}
	}
	return false
}

// userKeychains lists the user's keychain search list (normally just the
// login keychain).
func userKeychains(s *stores) []string {
	out, stderr, err := runSecurity("list-keychains", "-d", "user")
	if err != nil {
		reason, detail := securityFailure(stderr, err)
		s.fail("user-keychains", reason, detail)
		return nil
	}
	var kcs []string
	for _, l := range strings.Split(string(out), "\n") {
		if p := strings.Trim(strings.TrimSpace(l), `"`); p != "" {
			kcs = append(kcs, p)
		}
	}
	return kcs
}

func keychain(s *stores, path string, control finding.Control, detector string) {
	name := filepath.Base(path)
	out, stderr, err := runSecurity("find-certificate", "-a", "-p", path)
	if err != nil {
		reason, detail := securityFailure(stderr, err)
		s.fail(name, reason, detail)
		return
	}
	s.certs(name, out, control, detector)
}

var identityLine = regexp.MustCompile(`^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"(.*)"\s*$`)

// codesignIdentities records each valid code-signing identity: a long-lived
// signing key the user controls. Algorithm and size come from the identity's
// certificate when it can be found by label and SHA-1. search names the
// keychains to look in; nil means the default search list.
func codesignIdentities(s *stores, search []string) {
	const name = "codesigning"
	out, stderr, err := runSecurity(append([]string{"find-identity", "-v", "-p", "codesigning"}, search...)...)
	if err != nil {
		reason, detail := securityFailure(stderr, err)
		s.fail(name, reason, detail)
		return
	}
	s.cov.FilesRead++
	// Renewed identities share a label; ordering by SHA-1 keeps the ID
	// suffixes AssignIDs gives them stable from run to run.
	var ids [][2]string
	for _, l := range strings.Split(string(out), "\n") {
		if m := identityLine.FindStringSubmatch(l); m != nil {
			ids = append(ids, [2]string{strings.ToUpper(m[1]), m[2]})
		}
	}
	slices.SortFunc(ids, func(a, b [2]string) int { return strings.Compare(a[0], b[0]) })
	for _, id := range ids {
		sha, label := id[0], id[1]
		fd := finding.Finding{
			Surface: "local", Path: "store:" + name, Use: "signature", Control: "you",
			Detector: "local.keychain.codesign", Evidence: finding.Redact("code-signing identity: " + label),
			Attrs: map[string]string{},
		}
		if c, ok := identityCert(label, sha, search); ok {
			fd.Algorithm, fd.KeySize, fd.Curve = c.Algorithm, c.KeySize, c.Curve
			for k, v := range c.Attrs {
				fd.Attrs[k] = v
			}
		} else {
			// Still a signing identity, but its algorithm is unknown: a gap.
			fd.Attrs["algorithmInferred"] = "false"
			s.cov.Skipped = append(s.cov.Skipped, finding.Skip{Path: "store:" + name + "/" + sha,
				Reason: "unreadable", Detail: "identity certificate lookup failed"})
		}
		fd.Attrs["label"], fd.Attrs["sha1"] = label, sha
		s.findings = append(s.findings, fd)
	}
}

// identityCert finds the certificate with the given SHA-1 among those whose
// name matches label, in the search keychains (nil: the default list).
func identityCert(label, sha string, search []string) (finding.Finding, bool) {
	out, _, err := runSecurity(append([]string{"find-certificate", "-a", "-c", label, "-p"}, search...)...)
	if err != nil {
		return finding.Finding{}, false
	}
	for {
		var b *pem.Block
		b, out = pem.Decode(out)
		if b == nil {
			return finding.Finding{}, false
		}
		sum := sha1.Sum(b.Bytes)
		if b.Type != "CERTIFICATE" || !strings.EqualFold(hex.EncodeToString(sum[:]), sha) {
			continue
		}
		if fds, _ := storeCerts(label, pem.EncodeToMemory(b)); len(fds) == 1 {
			return fds[0], true
		}
		return finding.Finding{}, false
	}
}

// securityFailure turns a failed security run into a skip reason and the
// first non-empty line of its stderr.
func securityFailure(stderr string, err error) (finding.SkipReason, string) {
	if errors.Is(err, errSecurityTimeout) {
		return "timeout", err.Error()
	}
	detail := err.Error()
	for _, l := range strings.Split(stderr, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			detail = l
			break
		}
	}
	low := strings.ToLower(stderr)
	for _, w := range []string{"not permitted", "denied", "authoriz", "permission"} {
		if strings.Contains(low, w) {
			return "needs-elevation", detail
		}
	}
	return "unreadable", detail
}
