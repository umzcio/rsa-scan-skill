package rules_test

import (
	"testing"

	"rsascan/internal/code"
	"rsascan/internal/finding"
	"rsascan/internal/rules"
)

// TestCNSACategoryOfEveryDetector pins the cnsa2 category of every detector
// ID the scanners emit. The local scanner renames code.* detectors to
// local.*, so local config and SSH-directory key findings must land in the
// same category as their code and .pub counterparts.
func TestCNSACategoryOfEveryDetector(t *testing.T) {
	r, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"code.config.sshd": "network", "code.config.ssh": "network",
		"code.config.nginx": "web", "code.config.apache": "web", "code.config.haproxy": "web",
		"code.config.jwt": "other", "code.config.terraform": "other", "code.config.kms": "other",
		"local.config.sshd": "network", "local.config.ssh": "network",
		"local.config.nginx": "web", "local.config.apache": "web", "local.config.haproxy": "web",
		"local.config.jwt": "other", "local.config.terraform": "other", "local.config.kms": "other",
		"code.key.certificate": "other", "code.key.private-key": "other",
		"code.key.public-key": "other", "code.key.ssh-public-key": "other",
		"local.key.certificate": "other", "local.key.private-key": "other",
		"local.key.public-key": "other", "local.key.ssh-public-key": "other",
		"local.ssh.certificate": "network", "local.ssh.private-key": "network",
		"local.ssh.public-key": "network", "local.ssh.ssh-public-key": "network",
		"local.ssh.authorized-keys": "network", "local.ssh.known-hosts": "network",
		"local.truststore": "os", "local.store.certificate": "other",
		"local.keychain.codesign": "signing",
		"live.tls.version":        "web", "live.tls.kex": "web", "live.tls.pq": "web", "live.tls.cert": "web",
		"live.ssh.kex": "network", "live.ssh.hostkey": "network",
	}
	for _, name := range []string{"golang-x-crypto", "node-forge", "jsonwebtoken", "jose", "cryptography",
		"pycryptodome", "openssl", "bouncycastle", "ring", "rsa", "phpseclib"} {
		want["code.dep."+name] = "other"
	}
	for _, p := range code.SourcePatterns {
		want[p.ID] = "other"
	}
	for id, cat := range want {
		c := r.Classify(finding.Finding{Detector: id, Algorithm: "RSA", KeySize: 2048, Use: "signature", Control: "you"}, rules.CNSA2)
		if c.CNSACategory != cat {
			t.Errorf("%s: category %q, want %q", id, c.CNSACategory, cat)
		}
	}
}
