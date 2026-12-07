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
	"strings"
	"testing"
	"time"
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
			if f.Algorithm != "" || f.Attrs["label"] != orphan {
				t.Errorf("unmatched identity should have no algorithm: %+v", f)
			}
		default:
			t.Errorf("unknown identity %+v", f)
		}
	}

	if cov.FilesRead != 3 {
		t.Errorf("filesRead %d, want 3 (login, roots, codesigning)", cov.FilesRead)
	}
	if len(cov.Skipped) != 1 || cov.Skipped[0].Path != "store:System.keychain" || cov.Skipped[0].Reason != "needs-elevation" ||
		cov.Skipped[0].Detail != "security: SecKeychainSearchCopyNext: Operation not permitted" {
		t.Errorf("skips %+v", cov.Skipped)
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
