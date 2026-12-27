package code

import (
	"regexp"
	"strings"

	"rsascan/internal/finding"
)

// Pattern is one source-language detector. Langs holds the walker's language
// tags ("python", "javascript", ...); ID is "code.<primary lang>.<name>".
// When Curve is empty and Algorithm is ECDSA or ECDH, DetectSource looks for a
// curve name near the match.
type Pattern struct {
	ID        string
	Langs     []string
	Re        *regexp.Regexp
	Algorithm string
	Curve     string
	Use       finding.Use
	Attrs     map[string]string // copied onto each finding

	// Wide marks a detector whose match can span unrelated code between a
	// call's name and its algorithm: only a literal that is exactly an
	// algorithm name, at the match's end, stays readable in evidence.
	Wide bool
	// TokenOnly marks a detector for a key type that code also loads
	// existing keys into: evidence is the matched token alone, never the
	// call's arguments.
	TokenOnly bool
}

// wideLiteralRe is what a Wide detector's closing literal may be.
var wideLiteralRe = regexp.MustCompile(`^(?:RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH)$`)

var tokenOnlyIDs = map[string]bool{
	"code.python.x25519": true, "code.python.ed25519": true,
	"code.rust.x25519-dalek": true, "code.rust.ed25519-dalek": true,
	"code.c.evp-pkey-x25519": true, "code.c.evp-pkey-ed25519": true,
	"code.swift.ed25519": true, "code.swift.x25519": true,
}

// SourcePatterns is the full table of source-language detectors.
var SourcePatterns []Pattern

var patternsByLang = map[string][]int{}

const (
	sig = finding.Use("signature")
	kx  = finding.Use("key-exchange")
	enc = finding.Use("encryption")
)

var (
	langJS   = []string{"javascript", "typescript"}
	langJava = []string{"java", "kotlin"}
	langC    = []string{"c", "cpp"}
)

func addAttrs(id string, langs []string, re, alg, curve string, use finding.Use, attrs map[string]string) {
	add(id, langs, re, alg, curve, use)
	SourcePatterns[len(SourcePatterns)-1].Attrs = attrs
}

func add(id string, langs []string, re, alg, curve string, use finding.Use) {
	SourcePatterns = append(SourcePatterns, Pattern{
		ID: id, Langs: langs, Re: regexp.MustCompile(re), Algorithm: alg, Curve: curve, Use: use,
		Wide: strings.Contains(re, "{0,300}"), TokenOnly: tokenOnlyIDs[id],
	})
}

func init() {
	py := []string{"python"}
	add("code.python.rsa-generate", py, `\brsa\.generate_private_key`, "RSA", "", sig)
	add("code.python.rsa-pycrypto", py, `Crypto(?:dome)?\.PublicKey(?:\.|\s+import\s+)RSA\b|\bRSA\.generate\(`, "RSA", "", sig)
	add("code.python.ec-generate", py, `\bec\.generate_private_key`, "ECDSA", "", sig)
	add("code.python.x25519", py, `\bX25519PrivateKey`, "X25519", "X25519", kx)
	add("code.python.ed25519", py, `\bEd25519PrivateKey`, "EdDSA", "Ed25519", sig)
	add("code.python.dh-parameters", py, `\bdh\.generate_parameters`, "DH", "", kx)
	add("code.python.dsa-generate", py, `\bdsa\.generate_private_key`, "DSA", "", sig)

	add("code.javascript.rsa-keypair", langJS, `generateKeyPair(?:Sync)?\(\s*['"]rsa(?:-pss)?['"]`, "RSA", "", sig)
	add("code.javascript.ec-keypair", langJS, `generateKeyPair(?:Sync)?\(\s*['"]ec['"]`, "ECDSA", "", sig)
	add("code.javascript.ed25519-keypair", langJS, `generateKeyPair(?:Sync)?\(\s*['"]ed25519['"]`, "EdDSA", "Ed25519", sig)
	add("code.javascript.x25519-keypair", langJS, `generateKeyPair(?:Sync)?\(\s*['"]x25519['"]`, "X25519", "X25519", kx)
	add("code.javascript.dh-keypair", langJS, `generateKeyPair(?:Sync)?\(\s*['"]dh['"]`, "DH", "", kx)
	add("code.javascript.dsa-keypair", langJS, `generateKeyPair(?:Sync)?\(\s*['"]dsa['"]`, "DSA", "", sig)
	add("code.javascript.ecdh", langJS, `\bcreateECDH\b`, "ECDH", "", kx)
	add("code.javascript.dh", langJS, `\bcreateDiffieHellman(?:Group)?\b`, "DH", "", kx)
	add("code.javascript.subtle-rsa", langJS, `subtle\.generateKey\s*\([^;]{0,300}?(?:RSA-|RSASSA-)`, "RSA", "", sig)
	add("code.javascript.subtle-rsa-oaep", langJS, `subtle\.generateKey\s*\([^;]{0,300}?RSA-OAEP`, "RSA", "", enc)
	add("code.javascript.subtle-ecdsa", langJS, `subtle\.generateKey\s*\([^;]{0,300}?ECDSA`, "ECDSA", "", sig)
	add("code.javascript.subtle-ecdh", langJS, `subtle\.generateKey\s*\([^;]{0,300}?ECDH`, "ECDH", "", kx)

	goL := []string{"go"}
	add("code.go.rsa-generate", goL, `\brsa\.GenerateKey|\brsa\.GenerateMultiPrimeKey`, "RSA", "", sig)
	add("code.go.rsa-encrypt", goL, `\brsa\.Encrypt(?:OAEP|PKCS1v15)`, "RSA", "", enc)
	add("code.go.ecdsa-generate", goL, `\becdsa\.GenerateKey`, "ECDSA", "", sig)
	add("code.go.ecdh", goL, `\becdh\.P(?:256|384|521)\b`, "ECDH", "", kx)
	add("code.go.ecdh-x25519", goL, `\becdh\.X25519\b`, "X25519", "X25519", kx)
	add("code.go.ed25519", goL, `\bed25519\.GenerateKey`, "EdDSA", "Ed25519", sig)
	add("code.go.dsa-generate", goL, `\bdsa\.Generate(?:Key|Parameters)`, "DSA", "", sig)
	add("code.go.tls-curve", goL, `\btls\.CurveP(?:256|384|521)\b`, "ECDH", "", kx)
	add("code.go.tls-x25519", goL, `\btls\.X25519\b`, "X25519", "X25519", kx)
	add("code.go.mlkem", goL, `\bmlkem\.\w*`, "ML-KEM", "", kx)
	add("code.go.mldsa", goL, `\bmldsa\.\w*`, "ML-DSA", "", sig)

	add("code.java.rsa-keypair", langJava, `KeyPairGenerator\.getInstance\(\s*"RSA(?:SSA-PSS)?"`, "RSA", "", sig)
	add("code.java.ec-keypair", langJava, `KeyPairGenerator\.getInstance\(\s*"EC"`, "ECDSA", "", sig)
	add("code.java.dsa-keypair", langJava, `KeyPairGenerator\.getInstance\(\s*"DSA"`, "DSA", "", sig)
	add("code.java.dh-keypair", langJava, `KeyPairGenerator\.getInstance\(\s*"(?:DH|DiffieHellman)"`, "DH", "", kx)
	add("code.java.ed25519-keypair", langJava, `KeyPairGenerator\.getInstance\(\s*"(?:Ed25519|EdDSA)"`, "EdDSA", "Ed25519", sig)
	add("code.java.x25519-keypair", langJava, `KeyPairGenerator\.getInstance\(\s*"(?:X25519|XDH)"`, "X25519", "X25519", kx)
	add("code.java.ecdh-agreement", langJava, `KeyAgreement\.getInstance\(\s*"ECDH"`, "ECDH", "", kx)
	add("code.java.dh-agreement", langJava, `KeyAgreement\.getInstance\(\s*"(?:DH|DiffieHellman)"`, "DH", "", kx)
	add("code.java.x25519-agreement", langJava, `KeyAgreement\.getInstance\(\s*"(?:X25519|XDH)"`, "X25519", "X25519", kx)
	// Non-literal algorithm argument: ECDH is a guess for Claude's review to correct.
	addAttrs("code.java.keyagreement", langJava, `KeyAgreement\.getInstance\(`, "ECDH", "", kx, map[string]string{"algorithmInferred": "true"})
	add("code.java.sig-rsa", langJava, `Signature\.getInstance\(\s*"(?:[A-Za-z0-9_-]+(?i:with)RSA|RSASSA-PSS)`, "RSA", "", sig)
	add("code.java.sig-ecdsa", langJava, `Signature\.getInstance\(\s*"[A-Za-z0-9_-]+(?i:with)ECDSA`, "ECDSA", "", sig)
	add("code.java.rsa-cipher", langJava, `Cipher\.getInstance\(\s*"RSA`, "RSA", "", enc)

	cs := []string{"csharp"}
	add("code.csharp.rsa-create", cs, `\bRSA\.Create\b`, "RSA", "", sig)
	add("code.csharp.rsa-provider", cs, `\bRSACryptoServiceProvider\b`, "RSA", "", sig)
	add("code.csharp.ecdsa-create", cs, `\bECDsa\.Create\b|\bECDsaCng\b|\bECDsaOpenSsl\b`, "ECDSA", "", sig)
	add("code.csharp.ecdh-create", cs, `\bECDiffieHellman\.Create\b|\bECDiffieHellmanCng\b`, "ECDH", "", kx)
	add("code.csharp.dsa-create", cs, `\bDSA\.Create\b|\bDSACryptoServiceProvider\b`, "DSA", "", sig)

	rs := []string{"rust"}
	add("code.rust.rsa-new", rs, `\bRsaPrivateKey::new\b`, "RSA", "", sig)
	add("code.rust.p-curve", rs, `\bp(?:256|384|521)::`, "ECDSA", "", sig)
	add("code.rust.p-curve-ecdh", rs, `\bp(?:256|384|521)::ecdh\b`, "ECDH", "", kx)
	add("code.rust.x25519-dalek", rs, `\bx25519_dalek\b`, "X25519", "X25519", kx)
	add("code.rust.ed25519-dalek", rs, `\bed25519_dalek\b`, "EdDSA", "Ed25519", sig)
	add("code.rust.ring-agreement", rs, `\bring::agreement\b|\bagreement::(?:ECDH_|EphemeralPrivateKey|agree_ephemeral)`, "ECDH", "", kx)
	add("code.rust.ring-x25519", rs, `\b(?:ring::)?agreement::X25519\b`, "X25519", "X25519", kx)
	add("code.rust.ring-rsa", rs, `\b(?:ring::)?signature::(?:RSA_|RsaKeyPair|RsaParameters)`, "RSA", "", sig)
	add("code.rust.ring-ecdsa", rs, `\b(?:ring::)?signature::(?:ECDSA_|EcdsaKeyPair|EcdsaSigningAlgorithm)`, "ECDSA", "", sig)
	add("code.rust.ring-ed25519", rs, `\b(?:ring::)?signature::(?:ED25519|Ed25519KeyPair)`, "EdDSA", "Ed25519", sig)

	add("code.c.rsa-generate", langC, `\bRSA_generate_key(?:_ex)?\b`, "RSA", "", sig)
	add("code.c.evp-pkey-rsa", langC, `\bEVP_PKEY_RSA`, "RSA", "", sig)
	add("code.c.evp-rsa-gen", langC, `\bEVP_RSA_gen\b`, "RSA", "", sig)
	add("code.c.evp-pkey-ec", langC, `\bEVP_PKEY_EC\b`, "ECDSA", "", sig)
	add("code.c.ec-key-curve", langC, `\bEC_KEY_new_by_curve_name\b`, "ECDSA", "", sig)
	add("code.c.evp-pkey-x25519", langC, `\bEVP_PKEY_X25519\b`, "X25519", "X25519", kx)
	add("code.c.evp-pkey-ed25519", langC, `\bEVP_PKEY_ED25519\b`, "EdDSA", "Ed25519", sig)
	add("code.c.dh-generate", langC, `\bDH_generate_(?:key|parameters(?:_ex)?)\b`, "DH", "", kx)
	add("code.c.dsa-generate", langC, `\bDSA_generate_(?:key|parameters(?:_ex)?)\b`, "DSA", "", sig)

	php := []string{"php"}
	// openssl_pkey_new defaults to RSA when the key type is absent.
	// openssl_pkey_new defaults to RSA for an empty or keytype-less literal
	// array; a config variable is judged by its OPENSSL_KEYTYPE_* assignment.
	add("code.php.pkey-rsa", php, `\bopenssl_pkey_new\s*\(\s*(?:\)|\[|array\s*\()(?:[^;]{0,300}?OPENSSL_KEYTYPE_RSA\b)?`, "RSA", "", sig)
	add("code.php.pkey-ec", php, `\bopenssl_pkey_new\s*\([^;]{0,300}?OPENSSL_KEYTYPE_EC\b`, "ECDSA", "", sig)
	add("code.php.pkey-dh", php, `\bopenssl_pkey_new\s*\([^;]{0,300}?OPENSSL_KEYTYPE_DH\b`, "DH", "", kx)
	add("code.php.pkey-dsa", php, `\bopenssl_pkey_new\s*\([^;]{0,300}?OPENSSL_KEYTYPE_DSA\b`, "DSA", "", sig)
	add("code.php.keytype-rsa", php, `\bOPENSSL_KEYTYPE_RSA\b`, "RSA", "", sig)
	add("code.php.keytype-ec", php, `\bOPENSSL_KEYTYPE_EC\b`, "ECDSA", "", sig)
	add("code.php.keytype-dh", php, `\bOPENSSL_KEYTYPE_DH\b`, "DH", "", kx)
	add("code.php.keytype-dsa", php, `\bOPENSSL_KEYTYPE_DSA\b`, "DSA", "", sig)

	rb := []string{"ruby"}
	add("code.ruby.rsa", rb, `\bOpenSSL::PKey::RSA\b`, "RSA", "", sig)
	add("code.ruby.ec", rb, `\bOpenSSL::PKey::EC\b`, "ECDSA", "", sig)
	add("code.ruby.dh", rb, `\bOpenSSL::PKey::DH\b`, "DH", "", kx)
	add("code.ruby.dsa", rb, `\bOpenSSL::PKey::DSA\b`, "DSA", "", sig)

	sw := []string{"swift"}
	add("code.swift.ecdsa", sw, `\bP(?:256|384|521)\.`, "ECDSA", "", sig)
	add("code.swift.ecdh", sw, `\bP(?:256|384|521)\.KeyAgreement\b`, "ECDH", "", kx)
	add("code.swift.ed25519", sw, `\bCurve25519\.Signing\b`, "EdDSA", "Ed25519", sig)
	add("code.swift.x25519", sw, `\bCurve25519\.KeyAgreement\b`, "X25519", "X25519", kx)
	add("code.swift.seckey-rsa", sw, `\bkSecAttrKeyTypeRSA\b`, "RSA", "", sig)
	add("code.swift.seckey-ec", sw, `\bkSecAttrKeyTypeEC`, "ECDSA", "", sig)

	// Post-quantum use, recorded so a passing finding shows up. Go has its own
	// ML-KEM/ML-DSA stdlib patterns above but shares the hybrid names.
	allLangs := []string{"python", "javascript", "java", "csharp", "rust", "c", "php", "ruby", "swift", "go"}
	for _, l := range allLangs {
		langs := []string{l}
		switch l {
		case "javascript":
			langs = langJS
		case "java":
			langs = langJava
		case "c":
			langs = langC
		}
		add("code."+l+".x25519mlkem768", langs, `(?i)X25519[-_]?ML[-_]?KEM[-_]?768`, "X25519MLKEM768", "", kx)
		add("code."+l+".secp384r1mlkem1024", langs, `(?i)SecP384r1[-_]?ML[-_]?KEM[-_]?1024`, "SecP384r1MLKEM1024", "", kx)
		add("code."+l+".secp256r1mlkem768", langs, `(?i)SecP256r1[-_]?ML[-_]?KEM[-_]?768`, "SecP256r1MLKEM768", "", kx)
		if l == "go" {
			continue
		}
		add("code."+l+".mlkem", langs, `(?i)(?:^|[^a-z])ML[-_]?KEM[-_]?(?:512|768|1024)?`, "ML-KEM", "", kx)
		add("code."+l+".mldsa", langs, `(?i)(?:^|[^a-z])ML[-_]?DSA[-_]?(?:44|65|87)?`, "ML-DSA", "", sig)
	}

	for i, p := range SourcePatterns {
		for _, l := range p.Langs {
			patternsByLang[l] = append(patternsByLang[l], i)
		}
	}
}
