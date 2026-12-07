//go:build darwin

package local

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os/user"
	"slices"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
)

type fakeOut struct {
	stdout, stderr string
	err            error
}

// fakeSecurity replaces runSecurity with canned output keyed by the joined args.
func fakeSecurity(t *testing.T, outs map[string]fakeOut) {
	t.Helper()
	old := runSecurity
	t.Cleanup(func() { runSecurity = old })
	runSecurity = func(args ...string) ([]byte, string, error) {
		o, ok := outs[strings.Join(args, " ")]
		if !ok {
			t.Errorf("unexpected security call %q", args)
			return nil, "", errors.New("exit status 1")
		}
		return []byte(o.stdout), o.stderr, o.err
	}
}

func leafCert(t *testing.T, cn string) (pemText string, sha1Hex string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestDarwinParseSecurityPEMOutput(t *testing.T) {
	const login = "/Users/example/Library/Keychains/login.keychain-db"
	const label = "Apple Development: Example Dev (ABCDE12345)"
	const orphan = "Developer ID Application: Sample Org (FGHIJ67890)"
	leaf, _ := leafCert(t, "Example Leaf")
	signing, signingSHA := leafCert(t, label)
	other, _ := leafCert(t, orphan)
	const orphanSHA = "0123456789ABCDEF0123456789ABCDEF01234567"
	fakeSecurity(t, map[string]fakeOut{
		"list-keychains -d user":                   {stdout: "    \"" + login + "\"\n"},
		"find-certificate -a -p " + login:          {stdout: leaf + signing},
		"find-certificate -a -p " + systemKeychain: {stderr: "security: SecKeychainSearchCopyNext: Operation not permitted\nsecond line\n", err: errors.New("exit status 1")},
		"find-certificate -a -p " + rootsKeychain:  {stdout: string(caBundle(t, 3))},
		"find-identity -v -p codesigning":          {stdout: "  1) " + signingSHA + " \"" + label + "\"\n  2) " + orphanSHA + " \"" + orphan + "\"\n     2 valid identities found\n"},
		"find-certificate -a -c " + label + " -p":  {stdout: leaf + signing},
		"find-certificate -a -c " + orphan + " -p": {stdout: other},
	})
	fs, cov := scanStores(Options{})

	personal := find(fs, "local.store.certificate")
	if len(personal) != 2 {
		t.Fatalf("personal certs: %+v", personal)
	}
	for _, f := range personal {
		if f.Surface != "local" || f.Path != "store:login.keychain-db" || f.Control != "you" || f.Use != "certificate" ||
			f.Algorithm != "ECDSA" || f.Curve != "P-384" {
			t.Errorf("bad personal cert %+v", f)
		}
		for _, k := range []string{"subject", "issuer", "notAfter", "isCA", "sigAlgorithm", "fingerprint"} {
			if f.Attrs[k] == "" {
				t.Errorf("personal cert lacks attr %s: %+v", k, f.Attrs)
			}
		}
	}

	roots := find(fs, "local.truststore")
	if len(roots) != 3 {
		t.Fatalf("roots: %+v", roots)
	}
	for _, f := range roots {
		if f.Control != "vendor" || f.Path != "store:SystemRootCertificates.keychain" || f.Attrs["isCA"] != "true" {
			t.Errorf("bad root %+v", f)
		}
	}

	ids := find(fs, "local.keychain.codesign")
	if len(ids) != 2 {
		t.Fatalf("identities: %+v", ids)
	}
	for _, f := range ids {
		if f.Use != "signature" || f.Control != "you" || f.Path != "store:codesigning" || f.Attrs["label"] == "" || len(f.Attrs["sha1"]) != 40 {
			t.Errorf("bad identity %+v", f)
		}
		switch f.Attrs["sha1"] {
		case signingSHA:
			if f.Algorithm != "ECDSA" || f.KeySize != 384 || f.Attrs["label"] != label || f.Attrs["notAfter"] == "" {
				t.Errorf("identity without its certificate's key: %+v", f)
			}
		case orphanSHA:
			if f.Algorithm != "" || f.Attrs["label"] != orphan || f.Attrs["algorithmInferred"] != "false" {
				t.Errorf("unmatched identity should have no algorithm: %+v", f)
			}
		default:
			t.Errorf("unknown identity %+v", f)
		}
	}

	if cov.FilesRead != 3 {
		t.Errorf("filesRead %d, want 3 (login, roots, codesigning)", cov.FilesRead)
	}
	if len(cov.Skipped) != 2 || cov.Skipped[0].Path != "store:System.keychain" || cov.Skipped[0].Reason != "needs-elevation" ||
		cov.Skipped[0].Detail != "security: SecKeychainSearchCopyNext: Operation not permitted" {
		t.Errorf("skips %+v", cov.Skipped)
	}
	// The identity whose certificate was not found is a gap: its algorithm is unknown.
	if want := (finding.Skip{Path: "store:codesigning/" + orphanSHA, Reason: "unreadable", Detail: "identity certificate lookup failed"}); len(cov.Skipped) < 2 || cov.Skipped[1] != want {
		t.Errorf("lookup failure skip = %+v, want %+v", cov.Skipped, want)
	}
}

func TestDarwinSecurityFailureReasons(t *testing.T) {
	cases := []struct {
		stderr string
		err    error
		reason string
		detail string
	}{
		{"\nsecurity: could not read keychain\n", errors.New("exit status 50"), "unreadable", "security: could not read keychain"},
		{"User interaction is not allowed. Access denied\n", errors.New("exit status 1"), "needs-elevation", "User interaction is not allowed. Access denied"},
		{"", errSecurityTimeout, "timeout", errSecurityTimeout.Error()},
		{"", errors.New("exit status 1"), "unreadable", "exit status 1"},
	}
	for _, c := range cases {
		r, d := securityFailure(c.stderr, c.err)
		if string(r) != c.reason || d != c.detail {
			t.Errorf("securityFailure(%q, %v) = %s, %q; want %s, %q", c.stderr, c.err, r, d, c.reason, c.detail)
		}
	}
}

func TestDarwinListKeychainsFailure(t *testing.T) {
	fakeSecurity(t, map[string]fakeOut{
		"list-keychains -d user":                   {stderr: "boom\n", err: errors.New("exit status 1")},
		"find-certificate -a -p " + systemKeychain: {},
		"find-certificate -a -p " + rootsKeychain:  {},
		"find-identity -v -p codesigning":          {stdout: "     0 valid identities found\n"},
	})
	fs, cov := scanStores(Options{})
	if len(fs) != 0 || cov.FilesRead != 3 || len(cov.Skipped) != 1 || cov.Skipped[0].Path != "store:user-keychains" || cov.Skipped[0].Detail != "boom" {
		t.Errorf("findings %+v coverage %+v", fs, cov)
	}
}

func TestDarwinTrustStoreNonEmpty(t *testing.T) {
	fs, cov := scanStores(Options{})
	roots := find(fs, "local.truststore")
	if len(roots) <= 50 {
		t.Fatalf("only %d trust roots (skips %+v)", len(roots), cov.Skipped)
	}
	for _, f := range roots {
		if f.Control != "vendor" || f.Surface != "local" || !strings.HasPrefix(f.Path, "store:") {
			t.Errorf("bad root %+v", f)
		}
	}
}

func TestDarwinInvokingUserKeychain(t *testing.T) {
	lookup := func(name string) (*user.User, error) {
		if name != "alex" {
			return nil, user.UnknownUserError(name)
		}
		return &user.User{Username: "alex", HomeDir: "/Users/alex"}, nil
	}
	db := "/Users/alex/Library/Keychains/login.keychain-db"
	legacy := "/Users/alex/Library/Keychains/login.keychain"
	cases := []struct {
		name     string
		euid     int
		sudoUser string
		exists   []string
		want     string
	}{
		{"not elevated", 501, "alex", []string{db}, ""},
		{"root without sudo", 0, "", []string{db}, ""},
		{"sudo from root", 0, "root", []string{db}, ""},
		{"sudo", 0, "alex", []string{db}, db},
		{"sudo, legacy keychain", 0, "alex", []string{legacy}, legacy},
		{"sudo, no keychain", 0, "alex", nil, ""},
		{"sudo, unknown user", 0, "nobody-here", []string{db}, ""},
	}
	for _, c := range cases {
		exists := func(p string) bool { return slices.Contains(c.exists, p) }
		if got := sudoUserKeychain(c.euid, c.sudoUser, lookup, exists); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// TestDarwinElevatedReadsInvokingUsersKeychain: under sudo the user keychain
// search list is root's, so the invoking user's login keychain is named
// explicitly to every security call that reads user keychains.
func TestDarwinElevatedReadsInvokingUsersKeychain(t *testing.T) {
	const login = "/Users/alex/Library/Keychains/login.keychain-db"
	const label = "Apple Development: Example Dev (ABCDE12345)"
	old := invokingUserKeychain
	t.Cleanup(func() { invokingUserKeychain = old })
	invokingUserKeychain = func() string { return login }
	signing, signingSHA := leafCert(t, label)
	fakeSecurity(t, map[string]fakeOut{
		"find-certificate -a -p " + login:                                         {stdout: signing},
		"find-certificate -a -p " + systemKeychain:                                {},
		"find-certificate -a -p " + rootsKeychain:                                 {},
		"find-identity -v -p codesigning " + login + " " + systemKeychain:         {stdout: "  1) " + signingSHA + " \"" + label + "\"\n     1 valid identities found\n"},
		"find-certificate -a -c " + label + " -p " + login + " " + systemKeychain: {stdout: signing},
	})
	fs, cov := scanStores(Options{})
	if p := find(fs, "local.store.certificate"); len(p) != 1 || p[0].Path != "store:login.keychain-db" {
		t.Errorf("personal certs: %+v", p)
	}
	if ids := find(fs, "local.keychain.codesign"); len(ids) != 1 || ids[0].Algorithm != "ECDSA" {
		t.Errorf("identities: %+v", ids)
	}
	if len(cov.Skipped) != 0 {
		t.Errorf("skips %+v", cov.Skipped)
	}
}
