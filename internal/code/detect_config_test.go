package code

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rsascan/internal/finding"
)

func loadFile(t *testing.T, dir, name, kind string) File {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return File{Rel: dir + "/" + name, Abs: filepath.Join("testdata", dir, name), Data: data, Kind: FileKind(kind)}
}

// sum is a compact description of a finding for table comparison.
func sum(f finding.Finding) string {
	return fmt.Sprintf("%d %s %s %d %s %s", f.Line, f.Detector, f.Algorithm, f.KeySize, f.Curve, f.Use)
}

func TestDetectConfigTable(t *testing.T) {
	tests := []struct {
		file, kind string
		want       []string
	}{
		{"nginx.conf", "config:nginx.conf", []string{
			"3 code.config.nginx TLS1.0 0  protocol",
			"3 code.config.nginx TLS1.1 0  protocol",
			"4 code.config.nginx X25519MLKEM768 0  key-exchange",
			"4 code.config.nginx X25519 0 X25519 key-exchange",
			"4 code.config.nginx ECDH 0 P-384 key-exchange",
		}},
		{"httpd.conf", "config:conf", []string{
			"1 code.config.apache TLS1.0 0  protocol",
			"2 code.config.apache X25519 0 X25519 key-exchange",
			"2 code.config.apache ECDH 0 P-256 key-exchange",
		}},
		{"haproxy.cfg", "config:haproxy.cfg", []string{
			"2 code.config.haproxy X25519 0 X25519 key-exchange",
			"2 code.config.haproxy ECDH 0 P-384 key-exchange",
			"3 code.config.haproxy TLS1.1 0  protocol",
		}},
		{"sshd_config", "config:sshd_config", []string{
			"1 code.config.sshd RSA 0  signature",
			"2 code.config.sshd EdDSA 0 Ed25519 signature",
			"3 code.config.sshd X25519 0 X25519 key-exchange",
			"3 code.config.sshd ECDH 0 P-256 key-exchange",
			"3 code.config.sshd DH 2048  key-exchange",
			"4 code.config.sshd EdDSA 0 Ed25519 signature",
			"4 code.config.sshd RSA 0  signature",
			"4 code.config.sshd ECDSA 0 P-384 signature",
		}},
		{"ssh_config", "config:ssh_config", []string{
			"2 code.config.ssh X25519MLKEM768 0  key-exchange",
			"2 code.config.ssh X25519 0 X25519 key-exchange",
			"3 code.config.ssh RSA 0  signature",
		}},
		{"jwt.yaml", "config:yaml", []string{
			"2 code.config.jwt RSA 0  signature",
			"3 code.config.jwt ECDSA 0 P-384 signature",
		}},
		{"main.tf", "config:tf", []string{
			"2 code.config.terraform RSA 4096  signature",
			"6 code.config.terraform ECDSA 0 P-384 signature",
			"11 code.config.kms RSA 2048  encryption",
			"14 code.config.kms ECDSA 0 P-256 signature",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			got := DetectConfig(loadFile(t, "config", tc.file, tc.kind))
			var gs []string
			for _, g := range got {
				gs = append(gs, sum(g))
				if g.Surface != "code" || g.Control != "you" || g.Evidence == "" || g.Path != "config/"+tc.file {
					t.Errorf("bad finding %+v", g)
				}
			}
			if fmt.Sprint(gs) != fmt.Sprint(tc.want) {
				t.Errorf("got\n%q\nwant\n%q", gs, tc.want)
			}
		})
	}
}

func TestDetectConfigJWTInSource(t *testing.T) {
	f := File{Rel: "a.js", Kind: "source:javascript", Data: []byte("jwt.sign(p, k, { algorithm: 'PS256' });\nconst h = {\"alg\":\"EdDSA\"}\n")}
	got := DetectConfig(f)
	if len(got) != 2 || got[0].Algorithm != "RSA" || got[1].Algorithm != "EdDSA" || got[0].Use != "signature" {
		t.Fatalf("%+v", got)
	}
}

func TestDetectConfigIgnoresOtherKinds(t *testing.T) {
	if got := DetectConfig(File{Rel: "go.mod", Kind: "manifest:go", Data: []byte(`alg: "RS256"`)}); got != nil {
		t.Fatalf("%+v", got)
	}
}

func TestDetectConfigTerraformDefaultsAndEd25519(t *testing.T) {
	src := "resource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n}\nresource \"tls_private_key\" \"b\" {\n  algorithm = \"ED25519\"\n}\nresource \"aws_kms_key\" \"c\" {\n  key_spec = \"RSA_3072\"\n}\n"
	got := DetectConfig(File{Rel: "m.tf", Kind: "config:tf", Data: []byte(src)})
	var gs []string
	for _, g := range got {
		gs = append(gs, sum(g))
	}
	want := []string{
		"2 code.config.terraform RSA 2048  signature",
		"5 code.config.terraform EdDSA 0 Ed25519 signature",
		"8 code.config.kms RSA 3072  signature",
	}
	if fmt.Sprint(gs) != fmt.Sprint(want) {
		t.Fatalf("got %q", gs)
	}
	if got[0].Attrs["keySizeDefaulted"] != "true" {
		t.Errorf("%+v", got[0].Attrs)
	}
}

func TestDetectConfigSSHSntrupHybrid(t *testing.T) {
	data := []byte("KexAlgorithms sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n")
	var got []string
	for _, f := range DetectConfig(File{Rel: "sshd_config", Data: data, Kind: "config:sshd_config"}) {
		got = append(got, sum(f)+" "+f.Attrs["setting"])
	}
	want := []string{
		"1 code.config.sshd SNTRUP761X25519 0  key-exchange sntrup761x25519-sha512",
		"1 code.config.sshd SNTRUP761X25519 0  key-exchange sntrup761x25519-sha512@openssh.com",
		"1 code.config.sshd X25519 0 X25519 key-exchange curve25519-sha256",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// A leading "-" removes defaults from the whole list, so none of its names is
// in use; "+" and "^" add every name.
func TestDetectConfigSSHListModifiers(t *testing.T) {
	data := []byte("KexAlgorithms -diffie-hellman-group14-sha1,ecdh-sha2-nistp256\n" +
		"HostKeyAlgorithms -ssh-rsa,ecdsa-sha2-nistp256\n" +
		"KexAlgorithms +diffie-hellman-group14-sha1,ecdh-sha2-nistp384\n" +
		"HostKeyAlgorithms ^ssh-dss,ssh-rsa\n")
	var got []string
	for _, f := range DetectConfig(File{Rel: "sshd_config", Data: data, Kind: "config:sshd_config"}) {
		got = append(got, f.Attrs["setting"])
	}
	want := []string{"diffie-hellman-group14-sha1", "ecdh-sha2-nistp384", "ssh-dss", "ssh-rsa"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// One huge list line is handled in time linear in its length, and a setting
// listed many times is one finding.
func TestDetectConfigHugeListLine(t *testing.T) {
	line := "ssl_ecdh_curve " + strings.Repeat("P-256:", 300_000) + "secp384r1;\n"
	start := time.Now()
	got := DetectConfig(File{Rel: "nginx.conf", Data: []byte(line), Kind: "config:nginx"})
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	if len(got) != 2 || got[0].Curve != "P-256" || got[1].Curve != "P-384" {
		t.Errorf("%d findings, want P-256 and P-384 once each", len(got))
	}
}

// A key written inline where a HostKey path belongs reaches no attribute, and
// list entries that are not algorithm names are not stored.
func TestDetectConfigAttrsRedacted(t *testing.T) {
	marker := "MARKERb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQ/rsaMARKER"
	data := []byte("hostkey = \"" + marker + "\"\nKexAlgorithms ecdh-sha2-nistp256\x1b[31m,ecdh-sha2-nistp384\n")
	got := DetectConfig(File{Rel: "app.conf", Data: data, Kind: "config:sshd_config"})
	if len(got) != 2 {
		t.Fatalf("%d findings: %+v", len(got), got)
	}
	for _, f := range got {
		for k, v := range f.Attrs {
			if strings.Contains(v, "MARKER") || strings.Contains(v, "\x1b") {
				t.Errorf("attr %s=%q", k, v)
			}
		}
		if strings.Contains(f.Evidence, "MARKER") {
			t.Errorf("evidence %q", f.Evidence)
		}
	}
	if got[1].Attrs["setting"] != "ecdh-sha2-nistp384" {
		t.Errorf("setting: %+v", got[1].Attrs)
	}
}
