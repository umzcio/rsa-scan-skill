package code

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"rsascan/internal/finding"
)

var (
	nginxCurveRe  = regexp.MustCompile(`^\s*ssl_ecdh_curve\s+([^;#]+)`)
	nginxProtoRe  = regexp.MustCompile(`^\s*ssl_protocols\s+([^;#]+)`)
	apacheCurveRe = regexp.MustCompile(`(?i)^\s*SSLOpenSSLConfCmd\s+Curves\s+([^#\s]+)`)
	apacheProtoRe = regexp.MustCompile(`(?i)^\s*SSLProtocol\s+([^#]+)`)
	haCurveRe     = regexp.MustCompile(`^\s*ssl-default-bind-curves\s+([^\s#]+)`)
	haMinVerRe    = regexp.MustCompile(`\bssl-min-ver\s+(\S+)`)
	sshKexRe      = regexp.MustCompile(`(?i)^\s*KexAlgorithms[\s=]+([^\s#]+)`)
	sshHostAlgRe  = regexp.MustCompile(`(?i)^\s*HostKeyAlgorithms[\s=]+([^\s#]+)`)
	sshHostKeyRe  = regexp.MustCompile(`(?i)^\s*HostKey[\s=]+([^\s#]+)`)
	jwtRe         = regexp.MustCompile(`["']?\b(?:alg|algorithm|jwt_algorithm)["']?\s*[:=]\s*["'](?:(RS|PS|ES)(256|384|512)|(EdDSA))["']`)
	tfAlgRe       = regexp.MustCompile(`\balgorithm\s*=\s*"(RSA|ECDSA|ED25519)"`)
	tfBitsRe      = regexp.MustCompile(`\brsa_bits\s*=\s*"?(\d+)`)
	tfCurveRe     = regexp.MustCompile(`\becdsa_curve\s*=\s*"([^"]+)"`)
	kmsSpecRe     = regexp.MustCompile(`\b(?:customer_master_key_spec|key_spec)\s*=\s*"((?:RSA_|ECC_)[A-Z0-9_]+)"`)
	kmsUsageRe    = regexp.MustCompile(`\bkey_usage\s*=\s*"([A-Z_]+)"`)
)

// blockWindow is how many neighboring lines a Terraform/KMS match may look at
// for the size, curve or usage attribute of the same resource.
const blockWindow = 8

// DetectConfig finds quantum-vulnerable settings in one configuration file:
// nginx, Apache, HAProxy, sshd/ssh, JWT algorithm settings and Terraform/KMS
// key resources. Directives are matched wherever they appear, whatever the
// file's name. JWT settings are also looked for in source files. It returns
// nil for other kinds. IDs are not assigned.
func DetectConfig(f File) []finding.Finding {
	isConfig := strings.HasPrefix(string(f.Kind), "config:")
	if !isConfig && !strings.HasPrefix(string(f.Kind), "source:") {
		return nil
	}
	sshID := "code.config.sshd"
	if f.Kind == "config:ssh_config" {
		sshID = "code.config.ssh"
	}
	lines := strings.Split(string(bytes.ReplaceAll(f.Data, []byte("\r"), nil)), "\n")
	var out []finding.Finding
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		// The evidence is the same for every finding on the line, so it is
		// redacted once: a list line can hold hundreds of thousands of entries.
		ev, haveEv := "", false
		mk := func(detector, alg string) finding.Finding {
			if !haveEv {
				ev, haveEv = finding.Redact(t), true
			}
			return finding.Finding{
				Surface: "code", Path: f.Rel, Line: i + 1, Algorithm: alg,
				Control: "you", Detector: detector, Evidence: ev,
			}
		}
		lineStart := len(out)
		out = append(out, detectJWT(mk, line)...)
		if !isConfig {
			continue
		}
		if m := nginxCurveRe.FindStringSubmatch(line); m != nil {
			out = append(out, curveFindings(mk, "code.config.nginx", m[1])...)
		}
		if m := nginxProtoRe.FindStringSubmatch(line); m != nil {
			out = append(out, protoFindings(mk, "code.config.nginx", strings.Fields(m[1]))...)
		}
		if m := apacheCurveRe.FindStringSubmatch(line); m != nil {
			out = append(out, curveFindings(mk, "code.config.apache", m[1])...)
		}
		if m := apacheProtoRe.FindStringSubmatch(line); m != nil {
			out = append(out, protoFindings(mk, "code.config.apache", strings.Fields(m[1]))...)
		}
		if m := haCurveRe.FindStringSubmatch(line); m != nil {
			out = append(out, curveFindings(mk, "code.config.haproxy", m[1])...)
		}
		if m := haMinVerRe.FindStringSubmatch(line); m != nil {
			out = append(out, protoFindings(mk, "code.config.haproxy", []string{m[1]})...)
		}
		if m := sshKexRe.FindStringSubmatch(line); m != nil {
			out = append(out, kexFindings(mk, sshID, m[1])...)
		}
		if m := sshHostAlgRe.FindStringSubmatch(line); m != nil {
			out = append(out, hostAlgFindings(mk, sshID, m[1])...)
		} else if m := sshHostKeyRe.FindStringSubmatch(line); m != nil {
			out = append(out, hostKeyFinding(mk, sshID, m[1])...)
		}
		out = append(out, detectIaC(mk, lines, i)...)
		out = dedupeLine(out, lineStart)
	}
	return out
}

// dedupeLine drops findings from out[from:] that repeat an earlier one on
// the same line: the same setting listed twice is one finding.
func dedupeLine(out []finding.Finding, from int) []finding.Finding {
	if len(out)-from < 2 {
		return out
	}
	type key struct {
		detector, alg, curve, setting, evidence string
		size                                    int
		use                                     finding.Use
	}
	seen := map[key]bool{}
	kept := out[:from]
	for _, fd := range out[from:] {
		k := key{fd.Detector, fd.Algorithm, fd.Curve, strings.ToLower(fd.Attrs["setting"]), fd.Evidence, fd.KeySize, fd.Use}
		if !seen[k] {
			seen[k] = true
			kept = append(kept, fd)
		}
	}
	return kept
}

type mkFunc func(detector, alg string) finding.Finding

func detectJWT(mk mkFunc, line string) []finding.Finding {
	loc := jwtRe.FindStringSubmatchIndex(line)
	if loc == nil {
		return nil
	}
	m := make([]string, len(loc)/2)
	for i := range m {
		if loc[2*i] >= 0 {
			m[i] = line[loc[2*i]:loc[2*i+1]]
		}
	}
	fd := mk("code.config.jwt", "")
	fd.Use = "signature"
	// The line may sign with a literal secret (jwt.sign(p, "secret", ...)).
	if masked, _, ok := maskLiterals(line, "", loc[0], loc[1]-1, nil, 0); ok {
		fd.Evidence = finding.Redact(strings.TrimSpace(masked))
	} else {
		// String boundaries on the line cannot be trusted: show the match
		// alone, which the pattern limits to the member name and algorithm.
		fd.Evidence = finding.Redact(strings.Trim(line[loc[0]:loc[1]], "\"'"))
	}
	switch {
	case m[3] != "":
		fd.Algorithm, fd.Curve = "EdDSA", "Ed25519"
		fd.Attrs = map[string]string{"jwtAlg": "EdDSA"}
		return []finding.Finding{fd}
	case m[1] == "ES":
		fd.Algorithm = "ECDSA"
		fd.Curve = map[string]string{"256": "P-256", "384": "P-384", "512": "P-521"}[m[2]]
	default:
		fd.Algorithm = "RSA"
	}
	fd.Attrs = map[string]string{"jwtAlg": m[1] + m[2]}
	return []finding.Finding{fd}
}

// curveFindings emits one key-exchange finding per recognized curve or hybrid
// group in a colon- or comma-separated list.
func curveFindings(mk mkFunc, detector, list string) []finding.Finding {
	var out []finding.Finding
	for _, c := range splitList(list) {
		if alg, curve, ok := TLSGroup(c); ok {
			fd := mk(detector, alg)
			fd.Curve, fd.Use = curve, "key-exchange"
			fd.Attrs = map[string]string{"setting": c}
			out = append(out, fd)
		}
	}
	return out
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == ';' })
}

// TLSGroup maps a TLS group / curve name to canonical algorithm and curve.
func TLSGroup(name string) (alg, curve string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x25519":
		return "X25519", "X25519", true
	case "prime256v1", "secp256r1", "p-256", "p256":
		return "ECDH", "P-256", true
	case "secp384r1", "p-384", "p384":
		return "ECDH", "P-384", true
	case "secp521r1", "p-521", "p521":
		return "ECDH", "P-521", true
	case "x25519mlkem768":
		return "X25519MLKEM768", "", true
	case "secp256r1mlkem768":
		return "SecP256r1MLKEM768", "", true
	case "secp384r1mlkem1024":
		return "SecP384r1MLKEM1024", "", true
	}
	return "", "", false
}

// protoFindings flags TLS 1.0 and 1.1 in a protocol list. Entries that remove
// a protocol (a leading "-" or "!") are not findings.
func protoFindings(mk mkFunc, detector string, toks []string) []finding.Finding {
	var out []finding.Finding
	for _, tok := range toks {
		tok = strings.TrimPrefix(strings.TrimSpace(tok), "+")
		var alg string
		switch strings.ToLower(tok) {
		case "tlsv1", "tlsv1.0":
			alg = "TLS1.0"
		case "tlsv1.1":
			alg = "TLS1.1"
		default:
			continue
		}
		fd := mk(detector, alg)
		fd.Use = "protocol"
		fd.Attrs = map[string]string{"setting": tok}
		out = append(out, fd)
	}
	return out
}

var dhGroupBits = map[string]int{
	"diffie-hellman-group1-sha1": 1024, "diffie-hellman-group14-sha1": 2048,
	"diffie-hellman-group14-sha256": 2048, "diffie-hellman-group15-sha512": 3072,
	"diffie-hellman-group16-sha512": 4096, "diffie-hellman-group17-sha512": 6144,
	"diffie-hellman-group18-sha512": 8192, "diffie-hellman-group-exchange-sha1": 0,
	"diffie-hellman-group-exchange-sha256": 0,
}

// SSHKex maps an SSH KexAlgorithms entry to its canonical algorithm, curve
// and (for finite-field DH) group size. ok is false for names it does not
// know.
func SSHKex(name string) (alg, curve string, keySize int, ok bool) {
	switch {
	case strings.HasPrefix(name, "curve25519-sha256"):
		return "X25519", "X25519", 0, true
	case strings.HasPrefix(name, "mlkem768x25519-sha256"):
		return "X25519MLKEM768", "", 0, true
	case strings.HasPrefix(name, "sntrup761x25519-sha512"): // also the @openssh.com name
		return "SNTRUP761X25519", "", 0, true
	case strings.HasPrefix(name, "ecdh-sha2-nistp"):
		return "ECDH", map[string]string{"256": "P-256", "384": "P-384", "521": "P-521"}[strings.TrimPrefix(name, "ecdh-sha2-nistp")], 0, true
	case strings.HasPrefix(name, "diffie-hellman-group"):
		return "DH", "", dhGroupBits[name], true
	}
	return "", "", 0, false
}

// addedAlgorithms returns the names an OpenSSH algorithm list puts in effect.
// A leading "+" or "^" (append or prepend to the defaults) applies to the
// whole list, as does "-", which only removes defaults and so adds nothing.
func addedAlgorithms(list string) (string, bool) {
	list = strings.TrimSpace(list)
	if strings.HasPrefix(list, "-") {
		return "", false
	}
	return strings.TrimLeft(list, "+^"), true
}

var algNameRe = regexp.MustCompile(`^[A-Za-z0-9@._+-]{1,80}$`)

func kexFindings(mk mkFunc, detector, list string) []finding.Finding {
	list, ok := addedAlgorithms(list)
	if !ok {
		return nil
	}
	var out []finding.Finding
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		if !algNameRe.MatchString(e) {
			continue // not an algorithm name: nothing from it is stored
		}
		alg, curve, size, ok := SSHKex(e)
		if !ok {
			continue
		}
		fd := mk(detector, alg)
		fd.Curve, fd.KeySize = curve, size
		fd.Use = "key-exchange"
		fd.Attrs = map[string]string{"setting": e}
		out = append(out, fd)
	}
	return out
}

func hostAlgFindings(mk mkFunc, detector, list string) []finding.Finding {
	list, ok := addedAlgorithms(list)
	if !ok {
		return nil
	}
	var out []finding.Finding
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		if !algNameRe.MatchString(e) {
			continue // not an algorithm name: nothing from it is stored
		}
		name := strings.TrimSuffix(strings.TrimPrefix(e, "sk-"), "-cert-v01@openssh.com")
		var fd finding.Finding
		switch {
		case name == "ssh-rsa" || strings.HasPrefix(name, "rsa-sha2-"):
			fd = mk(detector, "RSA")
		case name == "ssh-dss":
			fd = mk(detector, "DSA")
		case strings.HasPrefix(name, "ecdsa-sha2-nistp"):
			fd = mk(detector, "ECDSA")
			fd.Curve = map[string]string{"256": "P-256", "384": "P-384", "521": "P-521"}[strings.TrimPrefix(name, "ecdsa-sha2-nistp")]
		case name == "ssh-ed25519":
			fd = mk(detector, "EdDSA")
			fd.Curve = "Ed25519"
		default:
			continue
		}
		fd.Use = "signature"
		fd.Attrs = map[string]string{"setting": e}
		out = append(out, fd)
	}
	return out
}

// hostKeyFinding reports a HostKey path, taking the algorithm from the
// conventional file name (ssh_host_rsa_key and friends). The key file itself
// is never opened here.
func hostKeyFinding(mk mkFunc, detector, path string) []finding.Finding {
	base := strings.ToLower(path[strings.LastIndexAny(path, `/\`)+1:])
	var fd finding.Finding
	switch {
	case strings.Contains(base, "rsa"):
		fd = mk(detector, "RSA")
	case strings.Contains(base, "ecdsa"):
		fd = mk(detector, "ECDSA")
	case strings.Contains(base, "ed25519"):
		fd = mk(detector, "EdDSA")
		fd.Curve = "Ed25519"
	case strings.Contains(base, "dsa") || strings.Contains(base, "dss"):
		fd = mk(detector, "DSA")
	default:
		return nil
	}
	fd.Use = "signature"
	// The value is scanned text, and a config can hold a key inline where a
	// path belongs: it gets the redaction and cap that evidence gets.
	fd.Attrs = map[string]string{"hostKey": finding.Redact(path)}
	return []finding.Finding{fd}
}

// detectIaC handles Terraform tls_private_key and KMS key specifications.
func detectIaC(mk mkFunc, lines []string, i int) []finding.Finding {
	line := lines[i]
	// near finds the first match of re in the same {...} block as line i,
	// preferring later lines, within blockWindow lines.
	near := func(re *regexp.Regexp) []string {
		depth := 0
		for j := i + 1; j < min(len(lines), i+blockWindow+1); j++ {
			if m := re.FindStringSubmatch(lines[j]); m != nil && depth == 0 {
				return m
			}
			depth += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
			if depth < 0 {
				break
			}
		}
		depth = 0
		for j := i - 1; j >= max(0, i-blockWindow); j-- {
			if m := re.FindStringSubmatch(lines[j]); m != nil && depth == 0 {
				return m
			}
			depth += strings.Count(lines[j], "}") - strings.Count(lines[j], "{")
			if depth < 0 {
				break
			}
		}
		return nil
	}
	var out []finding.Finding
	if m := tfAlgRe.FindStringSubmatch(line); m != nil {
		alg := m[1]
		if alg == "ED25519" {
			alg = "EdDSA"
		}
		fd := mk("code.config.terraform", alg)
		fd.Use = "signature"
		switch {
		case alg == "EdDSA":
			fd.Curve = "Ed25519"
		case alg == "RSA":
			if b := near(tfBitsRe); b != nil {
				fd.KeySize, _ = strconv.Atoi(b[1])
			} else { // provider default
				fd.KeySize = 2048
				fd.Attrs = map[string]string{"keySizeDefaulted": "true"}
			}
		default:
			if c := near(tfCurveRe); c != nil {
				fd.Curve = strings.ToUpper(strings.Replace(c[1], "P", "P-", 1))
			}
		}
		out = append(out, fd)
	}
	if m := kmsSpecRe.FindStringSubmatch(line); m != nil {
		spec := m[1]
		usage := ""
		if u := near(kmsUsageRe); u != nil {
			usage = u[1]
		}
		var fd finding.Finding
		if bits, ok := strings.CutPrefix(spec, "RSA_"); ok {
			fd = mk("code.config.kms", "RSA")
			fd.KeySize, _ = strconv.Atoi(bits)
		} else {
			switch spec {
			case "ECC_NIST_P256":
				fd = mk("code.config.kms", "ECDSA")
				fd.Curve = "P-256"
			case "ECC_NIST_P384":
				fd = mk("code.config.kms", "ECDSA")
				fd.Curve = "P-384"
			case "ECC_NIST_P521":
				fd = mk("code.config.kms", "ECDSA")
				fd.Curve = "P-521"
			case "ECC_SECG_P256K1":
				fd = mk("code.config.kms", "ECDSA")
				fd.Curve = "secp256k1"
			case "ECC_NIST_EDWARDS25519":
				fd = mk("code.config.kms", "EdDSA")
				fd.Curve = "Ed25519"
			default:
				return out
			}
		}
		fd.Use = "signature"
		switch usage {
		case "ENCRYPT_DECRYPT":
			fd.Use = "encryption"
		case "KEY_AGREEMENT":
			fd.Use = "key-exchange"
			if fd.Algorithm == "ECDSA" {
				fd.Algorithm = "ECDH"
			}
		}
		fd.Attrs = map[string]string{"keySpec": spec}
		out = append(out, fd)
	}
	return out
}
