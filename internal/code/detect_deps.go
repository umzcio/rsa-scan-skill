package code

import (
	"regexp"
	"strings"

	"rsascan/internal/finding"
)

// depRule recognizes one library in one ecosystem's manifest. Re must capture
// the version in its last group when the version sits on the same line.
// VersionAhead names a multi-line form (Maven): the version is on one of the
// next few lines.
type depRule struct {
	Name         string // detector suffix: code.dep.<Name>
	Library      string // shown in Attrs["library"]; "" means the first capture group
	Re           *regexp.Regexp
	VersionAhead *regexp.Regexp
	Algorithm    string // only where the library is a single-algorithm library
}

const depLookAhead = 4

var depRules = map[string][]depRule{
	"go": {
		{Name: "golang-x-crypto", Library: "golang.org/x/crypto", Re: regexp.MustCompile(`^\s*(?:require\s+)?golang\.org/x/crypto\s+(v[^\s]+)`)},
	},
	"npm": {
		{Name: "node-forge", Library: "node-forge", Re: regexp.MustCompile(`"node-forge"\s*:\s*"([^"]*)"`)},
		{Name: "jsonwebtoken", Library: "jsonwebtoken", Re: regexp.MustCompile(`"jsonwebtoken"\s*:\s*"([^"]*)"`)},
		{Name: "jose", Library: "jose", Re: regexp.MustCompile(`"jose"\s*:\s*"([^"]*)"`)},
	},
	"python": {
		{Name: "cryptography", Library: "cryptography", Re: pyDep("cryptography")},
		{Name: "pycryptodome", Library: "pycryptodome", Re: pyDep("pycryptodome")},
		{Name: "pycryptodome", Library: "pycryptodomex", Re: pyDep("pycryptodomex")},
		{Name: "openssl", Library: "pyOpenSSL", Re: pyDep("pyopenssl")},
	},
	"maven": {
		{Name: "bouncycastle", Re: regexp.MustCompile(`<artifactId>\s*(bc(?:prov|pkix|tls|util)[\w.-]*)\s*</artifactId>`),
			VersionAhead: regexp.MustCompile(`<version>\s*([^<\s]+)\s*</version>`)},
	},
	"gradle": {
		{Name: "bouncycastle", Re: regexp.MustCompile(`["']org\.bouncycastle:([\w.-]+):([^"'\s]+)["']`)},
	},
	"nuget": {
		{Name: "bouncycastle", Re: regexp.MustCompile(`(?i)(?:Include|id)="(BouncyCastle[\w.]*)"[^>]*?\bversion="([^"]*)"`)},
	},
	"cargo": {
		{Name: "ring", Library: "ring", Re: cargoDep("ring")},
		{Name: "rsa", Library: "rsa", Re: cargoDep("rsa"), Algorithm: "RSA"},
		{Name: "openssl", Library: "openssl", Re: cargoDep("openssl")},
	},
	"ruby": {
		{Name: "openssl", Library: "openssl", Re: regexp.MustCompile(`^\s*gem\s+["']openssl["'](?:\s*,\s*["']([^"']*)["'])?`)},
	},
	"composer": {
		{Name: "phpseclib", Library: "phpseclib/phpseclib", Re: regexp.MustCompile(`"phpseclib/phpseclib"\s*:\s*"([^"]*)"`)},
	},
}

// pyDep matches a requirements/pyproject entry and captures a version.
func pyDep(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:^|["'\s,\[])` + name + `(?:\[[^\]]*\])?(?:\s*[=~<>!^]+\s*["']?[~^]?=?\s*([0-9][\w.]*)|\s*(?:["',\]]|$))`)
}

// cargoDep matches name = "1.0" and name = { version = "1.0", ... }.
func cargoDep(name string) *regexp.Regexp {
	return regexp.MustCompile(`^\s*` + name + `\s*=\s*(?:"[=^~<>]*([^"]*)"|\{[^}]*\bversion\s*=\s*"[=^~<>]*([^"]*)")`)
}

var cargoTableRe = regexp.MustCompile(`^\s*\[(?:[\w-]+\.)?dependencies\.(ring|rsa|openssl)\]`)
var cargoVersionRe = regexp.MustCompile(`^\s*version\s*=\s*"[=^~<>]*([^"]*)"`)

// DetectDeps reports uses of crypto libraries in a package manifest. Each
// finding is Use "dependency" with the library and version in Attrs. The
// algorithm is set only for single-algorithm libraries (the rsa crate). IDs
// are not assigned.
func DetectDeps(f File) []finding.Finding {
	eco, ok := strings.CutPrefix(string(f.Kind), "manifest:")
	if !ok {
		return nil
	}
	rules := depRules[eco]
	if len(rules) == 0 {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(f.Data), "\r", ""), "\n")
	var out []finding.Finding
	emit := func(r depRule, n int, library, version string) {
		if r.Library != "" {
			library = r.Library
		}
		version = cleanVersion(version)
		attrs := map[string]string{"library": library, "ecosystem": eco}
		if version != "" {
			attrs["version"] = version
		}
		out = append(out, finding.Finding{
			Surface: "code", Path: f.Rel, Line: n, Algorithm: r.Algorithm, Use: "dependency",
			Control: "you", Detector: "code.dep." + r.Name, Evidence: library, // version in Attrs only: bumps keep the ID
			Attrs: attrs,
		})
	}
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		for _, r := range rules {
			m := r.Re.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			library, version := "", ""
			switch {
			case r.VersionAhead != nil:
				library = m[1]
				for _, l := range lines[i+1 : min(len(lines), i+1+depLookAhead)] {
					if v := r.VersionAhead.FindStringSubmatch(l); v != nil {
						version = v[1]
						break
					}
				}
			case r.Library == "" && len(m) > 2: // library, version
				library, version = m[1], m[2]
			case r.Library == "":
				library = m[1]
			default:
				for _, g := range m[1:] { // last non-empty capture is the version
					if g != "" {
						version = g
					}
				}
			}
			emit(r, i+1, library, version)
		}
		if eco == "cargo" {
			if m := cargoTableRe.FindStringSubmatch(line); m != nil {
				for _, r := range rules {
					if r.Name != m[1] {
						continue
					}
					version := ""
					for _, l := range lines[i+1 : min(len(lines), i+1+depLookAhead)] {
						if strings.HasPrefix(strings.TrimSpace(l), "[") {
							break
						}
						if v := cargoVersionRe.FindStringSubmatch(l); v != nil {
							version = v[1]
							break
						}
					}
					emit(r, i+1, "", version)
				}
			}
		}
	}
	return out
}

var (
	plainVersionRe = regexp.MustCompile(`^[\w.^~<>=*+|,! -]{1,64}$`)
	aliasVersionRe = regexp.MustCompile(`^(?:workspace|catalog):[\w.^~<>=*+ -]{0,64}$`)
	urlSchemeRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]{0,31}://`)
	urlRestRe      = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]{1,128}(?:/[A-Za-z0-9._~/-]{0,256})?$`)
)

// cleanVersion keeps ordinary version specs. A URL (git or tarball) keeps
// only its scheme, host and path: user information, query string and
// fragment may all carry credentials, however they are written. Anything
// else, or a URL that does not parse cleanly, is replaced as a whole.
func cleanVersion(v string) string {
	if v == "" || plainVersionRe.MatchString(v) || aliasVersionRe.MatchString(v) {
		return v
	}
	scheme := urlSchemeRe.FindString(v)
	if scheme == "" {
		return "[REDACTED]"
	}
	rest := v[len(scheme):]
	// User information ends at the last "@": a password may itself hold
	// "@", "/", ":" or "#".
	userinfo := false
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest, userinfo = rest[i+1:], true
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if !urlRestRe.MatchString(rest) {
		return "[REDACTED]"
	}
	if userinfo {
		rest = "[REDACTED]@" + rest
	}
	return finding.Redact(scheme + rest)
}
