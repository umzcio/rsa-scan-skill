//go:build darwin

package local

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os/exec"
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

// scanStores reads the user's keychains and the System keychain (control
// you), the system trust roots (vendor) and the code-signing identities.
func scanStores(Options) ([]finding.Finding, finding.Coverage) {
	s := &stores{}
	keychains := userKeychains(s)
	if !containsPath(keychains, systemKeychain) {
		keychains = append(keychains, systemKeychain)
	}
	for _, kc := range keychains {
		keychain(s, kc, "you", "local.store.certificate")
	}
	keychain(s, rootsKeychain, "vendor", "local.truststore")
	codesignIdentities(s)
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
// certificate when it can be found by label and SHA-1.
func codesignIdentities(s *stores) {
	const name = "codesigning"
	out, stderr, err := runSecurity("find-identity", "-v", "-p", "codesigning")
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
		if c, ok := identityCert(label, sha); ok {
			fd.Algorithm, fd.KeySize, fd.Curve = c.Algorithm, c.KeySize, c.Curve
			for k, v := range c.Attrs {
				fd.Attrs[k] = v
			}
		}
		fd.Attrs["label"], fd.Attrs["sha1"] = label, sha
		s.findings = append(s.findings, fd)
	}
}

// identityCert finds the certificate with the given SHA-1 among those whose
// name matches label.
func identityCert(label, sha string) (finding.Finding, bool) {
	out, _, err := runSecurity("find-certificate", "-a", "-c", label, "-p")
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
