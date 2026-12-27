package code

import (
	"fmt"
	"strings"
	"testing"

	"rsascan/internal/finding"
)

func TestDetectDepsTable(t *testing.T) {
	tests := []struct {
		file, kind string
		want       []string // line detector library version algorithm
	}{
		{"go.mod", "manifest:go", []string{"6 code.dep.golang-x-crypto golang.org/x/crypto v0.17.0 "}},
		{"package.json", "manifest:npm", []string{
			"4 code.dep.jsonwebtoken jsonwebtoken ^9.0.0 ",
			"5 code.dep.node-forge node-forge 1.3.1 ",
			"6 code.dep.jose jose ~5.2.0 "}},
		{"requirements.txt", "manifest:python", []string{
			"2 code.dep.cryptography cryptography 42.0.5 ",
			"3 code.dep.pycryptodome pycryptodome 3.20 "}},
		{"pom.xml", "manifest:maven", []string{"5 code.dep.bouncycastle bcprov-jdk18on 1.77 "}},
		{"build.gradle", "manifest:gradle", []string{"2 code.dep.bouncycastle bcpkix-jdk18on 1.78 "}},
		{"app.csproj", "manifest:nuget", []string{"3 code.dep.bouncycastle BouncyCastle.Cryptography 2.2.1 "}},
		{"Cargo.toml", "manifest:cargo", []string{
			"2 code.dep.ring ring 0.17 ",
			"3 code.dep.rsa rsa 0.9.6 RSA",
			"6 code.dep.openssl openssl 0.10.64 "}},
		{"Gemfile", "manifest:ruby", []string{"2 code.dep.openssl openssl ~> 3.2 "}},
		{"composer.json", "manifest:composer", []string{"1 code.dep.phpseclib phpseclib/phpseclib ^3.0 "}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			got := DetectDeps(loadFile(t, "deps", tc.file, tc.kind))
			var gs []string
			for _, g := range got {
				gs = append(gs, fmt.Sprintf("%d %s %s %s %s", g.Line, g.Detector, g.Attrs["library"], g.Attrs["version"], g.Algorithm))
				if g.Use != "dependency" || g.Surface != "code" || g.Evidence == "" {
					t.Errorf("bad finding %+v", g)
				}
			}
			if fmt.Sprint(gs) != fmt.Sprint(tc.want) {
				t.Errorf("got\n%q\nwant\n%q", gs, tc.want)
			}
		})
	}
}

func TestDetectDepsIgnoresOtherKinds(t *testing.T) {
	if got := DetectDeps(File{Kind: "source:go", Data: []byte("golang.org/x/crypto v1.0.0")}); got != nil {
		t.Fatal(got)
	}
}

func TestDetectDepsScrubsCredentialVersions(t *testing.T) {
	data := "{\n \"jose\": \"git+https://user:ghp_abc123@github.com/org/jose.git\",\n \"node-forge\": \"https://user:pass@host/x.tgz\",\n \"jsonwebtoken\": \"^9.0.0\"\n}\n"
	got := DetectDeps(File{Rel: "package.json", Kind: "manifest:npm", Data: []byte(data)})
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	for _, g := range got[:2] {
		all := g.Evidence + g.Attrs["version"] + g.Attrs["library"]
		for _, secret := range []string{"ghp_abc123", "user:pass", "pass@"} {
			if strings.Contains(all, secret) {
				t.Errorf("leaked %q in %+v", secret, g)
			}
		}
		if !strings.Contains(g.Attrs["version"], "://[REDACTED]@") {
			t.Errorf("version %q", g.Attrs["version"])
		}
	}
	if got[2].Attrs["version"] != "^9.0.0" || got[0].Attrs["library"] != "jose" {
		t.Errorf("%+v", got)
	}
}

// TestDetectDepsVersionNotInEvidence: a version bump must not change the
// finding ID, so the version lives in Attrs only.
func TestDetectDepsVersionNotInEvidence(t *testing.T) {
	old := DetectDeps(File{Rel: "requirements.txt", Kind: "manifest:python", Data: []byte("cryptography==41.0.0\n")})
	cur := DetectDeps(File{Rel: "requirements.txt", Kind: "manifest:python", Data: []byte("cryptography==42.0.5\n")})
	if len(old) != 1 || len(cur) != 1 {
		t.Fatalf("%+v %+v", old, cur)
	}
	if old[0].Evidence != "cryptography" || cur[0].Attrs["version"] != "42.0.5" {
		t.Errorf("evidence %q attrs %v", old[0].Evidence, cur[0].Attrs)
	}
	finding.AssignIDs(old)
	finding.AssignIDs(cur)
	if old[0].ID != cur[0].ID {
		t.Errorf("version bump changed the ID: %s -> %s", old[0].ID, cur[0].ID)
	}
}

// No part of a URL's credentials, query or fragment reaches the version,
// however they are written; values that do not parse are replaced whole.
func TestCleanVersionURLs(t *testing.T) {
	for in, want := range map[string]string{
		"^9.0.0":                                  "^9.0.0",
		"^3.0 || ^2.0":                            "^3.0 || ^2.0",
		"workspace:*":                             "workspace:*",
		"git+https://host/o/r.git":                "git+https://host/o/r.git",
		"git+https://user:MARK@ER@host/o/r.git":   "git+https://[REDACTED]@host/o/r.git",
		"https://user:MARK/ER@host/x.tgz":         "https://[REDACTED]@host/x.tgz",
		"https://user:MA:RK#ER@host/x.tgz#MARKER": "https://[REDACTED]@host/x.tgz",
		"https://host/x.tgz?anything=MARKER&x=1":  "https://host/x.tgz",
		"https://host/x.tgz#MARKER":               "https://host/x.tgz",
		"https://host/pa th/MARKER":               "[REDACTED]",
		"git@host:org/MARKER.git":                 "[REDACTED]",
		"github:org/repo#MARKER":                  "[REDACTED]",
	} {
		if got := cleanVersion(in); got != want || strings.Contains(got, "MARK") || strings.Contains(got, "ER@") {
			t.Errorf("cleanVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDetectDepsURLCredentialsPerEcosystem(t *testing.T) {
	const url = "https://user:MARK@ER/x@host/pkg.tgz?key=MARKER#MARKER"
	for _, tc := range []struct{ rel, kind, data string }{
		{"package.json", "manifest:npm", "{\n \"jose\": \"" + url + "\"\n}\n"},
		{"composer.json", "manifest:composer", "{\n \"phpseclib/phpseclib\": \"" + url + "\"\n}\n"},
		{"Cargo.toml", "manifest:cargo", "[dependencies]\nring = \"" + url + "\"\nrsa = { version = \"" + url + "\" }\n"},
	} {
		got := DetectDeps(File{Rel: tc.rel, Kind: FileKind(tc.kind), Data: []byte(tc.data)})
		if len(got) == 0 {
			t.Errorf("%s: no findings", tc.rel)
		}
		for _, g := range got {
			if v := g.Attrs["version"]; v != "https://[REDACTED]@host/pkg.tgz" || strings.Contains(g.Evidence, "MARK") {
				t.Errorf("%s: version %q evidence %q", tc.rel, v, g.Evidence)
			}
		}
	}
}
