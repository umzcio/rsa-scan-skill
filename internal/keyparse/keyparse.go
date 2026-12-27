// Package keyparse reads certificates, private keys, public keys and SSH
// public keys and reports what algorithm and size they use. It never exposes
// private key material: KeyInfo has no field that can hold key bytes, and
// private keys are parsed in memory only to derive the algorithm, size and the
// fingerprint of the matching public key.
package keyparse

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA keys must still be recognized
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	encasn1 "encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
	casn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"
)

// Kind says what a parsed object was.
type Kind string

const (
	KindCertificate  Kind = "certificate"
	KindPrivateKey   Kind = "private-key"
	KindPublicKey    Kind = "public-key"
	KindSSHPublicKey Kind = "ssh-public-key"
)

// MaxFileSize is the largest input ParseBytes will look at.
const MaxFileSize = 4 << 20

// ErrTooLarge is returned for inputs over MaxFileSize.
var ErrTooLarge = errors.New("keyparse: input exceeds MaxFileSize")

// ErrNoKeys is returned when the input holds nothing recognizable.
var ErrNoKeys = errors.New("keyparse: no key or certificate found")

// KeyInfo describes one key or certificate. It deliberately has no field
// capable of holding private key bytes.
type KeyInfo struct {
	Kind        Kind
	Algorithm   string // canonical, as in finding.Finding; "" if unknown
	KeySize     int    // bits (PQ: parameter number); 0 if unknown
	Curve       string
	Encrypted   bool   // private key we could not open
	Fingerprint string // SHA256:<base64> of the PUBLIC key, "" if unknown
	Line        int    // 1-based line of an SSH public-key line; 0 otherwise

	// Certificate only.
	Subject, Issuer, SigAlgorithm string
	NotAfter                      time.Time
	IsCA                          bool
	SANs                          []string
}

// pubDesc is the algorithm description of a public key.
type pubDesc struct {
	alg   string
	size  int
	curve string
}

// describePub classifies a Go public key (or an ssh-provided one).
func describePub(pub any) pubDesc {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return pubDesc{"RSA", k.N.BitLen(), ""}
	case *ecdsa.PublicKey:
		return pubDesc{"ECDSA", k.Curve.Params().BitSize, k.Curve.Params().Name}
	case ed25519.PublicKey:
		return pubDesc{"EdDSA", 256, "Ed25519"}
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return pubDesc{"X25519", 256, "X25519"}
		}
		return pubDesc{}
	case *dsa.PublicKey:
		return pubDesc{"DSA", k.P.BitLen(), ""}
	case *mldsa.PublicKey:
		// Parameters().String() is "ML-DSA-44" etc.
		s := k.Parameters().String()
		n, _ := strconv.Atoi(s[strings.LastIndex(s, "-")+1:])
		return pubDesc{"ML-DSA", n, ""}
	}
	return pubDesc{}
}

// publicOf returns the public half of a parsed private key.
func publicOf(priv any) any {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *rsa.PublicKey: // from rsaPublicFromPKCS1
		return k
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	case ed25519.PrivateKey:
		return k.Public()
	case *ed25519.PrivateKey:
		return k.Public()
	case *ecdh.PrivateKey:
		return k.PublicKey()
	case *dsa.PrivateKey:
		return &k.PublicKey
	case *mldsa.PrivateKey:
		return k.PublicKey()
	}
	return nil
}

// fingerprint returns SHA256:<base64> of a public key: the OpenSSH fingerprint
// where SSH can represent the key, otherwise a SHA-256 of its PKIX encoding.
func fingerprint(pub any) string {
	if pub == nil {
		return ""
	}
	if sp, err := ssh.NewPublicKey(pub); err == nil {
		return ssh.FingerprintSHA256(sp)
	}
	if k, ok := pub.(*dsa.PublicKey); ok {
		return dssFingerprint(marshalDSS(k))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func fromPub(kind Kind, pub any) KeyInfo {
	d := describePub(pub)
	return KeyInfo{Kind: kind, Algorithm: d.alg, KeySize: d.size, Curve: d.curve, Fingerprint: fingerprint(pub)}
}

// ParseBytes parses PEM (multi-block), DER certificates, OpenSSH private keys
// and ssh-* public key lines. Inputs over MaxFileSize are rejected unparsed.
func ParseBytes(data []byte) (infos []KeyInfo, err error) {
	if len(data) > MaxFileSize {
		return nil, ErrTooLarge
	}
	defer func() { // last-resort guard around third-party parsers
		if r := recover(); r != nil {
			infos, err = nil, fmt.Errorf("keyparse: parser panic: %v", r)
		}
	}()

	var firstErr error
	rest := data
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		ki, ok, perr := parseBlock(block)
		if perr != nil && firstErr == nil {
			firstErr = perr
		}
		if ok {
			infos = append(infos, ki)
		}
	}
	if !sawPEM {
		if cert, cerr := x509.ParseCertificate(data); cerr == nil {
			return []KeyInfo{fromCert(cert)}, nil
		}
		infos = ParseAuthorizedKeys(data)
	}
	if len(infos) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, ErrNoKeys
	}
	return infos, nil
}

func fromCert(c *x509.Certificate) KeyInfo {
	ki := fromPub(KindCertificate, c.PublicKey)
	ki.Subject = c.Subject.String()
	ki.Issuer = c.Issuer.String()
	ki.SigAlgorithm = c.SignatureAlgorithm.String()
	ki.NotAfter = c.NotAfter
	ki.IsCA = c.IsCA
	ki.SANs = append(ki.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		ki.SANs = append(ki.SANs, ip.String())
	}
	ki.SANs = append(ki.SANs, c.EmailAddresses...)
	for _, u := range c.URIs {
		ki.SANs = append(ki.SANs, u.String())
	}
	return ki
}

// FromCert describes an already-parsed certificate (used by the live scanner).
func FromCert(c *x509.Certificate) KeyInfo { return fromCert(c) }

// hintAlg maps legacy PEM block types to the algorithm they imply.
var hintAlg = map[string]string{
	"RSA PRIVATE KEY": "RSA",
	"EC PRIVATE KEY":  "ECDSA",
	"DSA PRIVATE KEY": "DSA",
}

// parseBlock returns ok=true when the block yields a KeyInfo; ok=false means
// nothing reportable (an unknown block type, or err for a malformed one).
func parseBlock(b *pem.Block) (ki KeyInfo, ok bool, err error) {
	switch b.Type {
	case "CERTIFICATE", "X509 CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return ki, false, fmt.Errorf("keyparse: certificate: %w", err)
		}
		return fromCert(c), true, nil

	case "PUBLIC KEY":
		pub, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return ki, false, fmt.Errorf("keyparse: public key: %w", err)
		}
		return fromPub(KindPublicKey, pub), true, nil

	case "RSA PUBLIC KEY":
		pub, err := x509.ParsePKCS1PublicKey(b.Bytes)
		if err != nil {
			return ki, false, fmt.Errorf("keyparse: rsa public key: %w", err)
		}
		return fromPub(KindPublicKey, pub), true, nil

	case "ENCRYPTED PRIVATE KEY": // PKCS#8 encrypted: algorithm not visible
		return KeyInfo{Kind: KindPrivateKey, Encrypted: true}, true, nil

	case "OPENSSH PRIVATE KEY":
		return parseOpenSSH(b), true, nil

	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY":
		hint := hintAlg[b.Type]
		if x509.IsEncryptedPEMBlock(b) { //nolint:staticcheck // only to detect, never to decrypt
			return KeyInfo{Kind: KindPrivateKey, Algorithm: hint, Encrypted: true}, true, nil
		}
		priv := parsePrivateDER(b)
		if pub := publicOf(priv); pub != nil {
			ki = fromPub(KindPrivateKey, pub)
			return ki, true, nil
		}
		// Recognizably a private key even if we cannot open it (e.g. DSA).
		return KeyInfo{Kind: KindPrivateKey, Algorithm: hint}, true, nil
	}
	return ki, false, nil
}

// parsePrivateDER parses an unencrypted private key block; the result must not
// escape the caller's stack frame beyond deriving public information.
func parsePrivateDER(b *pem.Block) any {
	switch b.Type {
	case "RSA PRIVATE KEY":
		if k := rsaPublicFromPKCS1(b.Bytes); k != nil {
			return k
		}
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			return k
		}
	case "DSA PRIVATE KEY":
		if k := parseDSAPrivateDER(b.Bytes); k != nil {
			return k
		}
	case "PRIVATE KEY":
		if inner, isRSA := pkcs8RSA(b.Bytes); isRSA {
			if k := rsaPublicFromPKCS1(inner); k != nil {
				return k
			}
			return nil
		}
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			return k
		}
	}
	return nil
}

var oidRSA = encasn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}

// rsaPublicFromPKCS1 reads only the modulus and public exponent of a PKCS#1
// RSA private key. The standard parsers validate and precompute the private
// key, which costs time cubic in the size of primes a crafted file chooses;
// the inventory needs the public half alone, and reading it is linear.
func rsaPublicFromPKCS1(der []byte) *rsa.PublicKey {
	in := cryptobyte.String(der)
	var seq cryptobyte.String
	var version, e int
	n := new(big.Int)
	if !in.ReadASN1(&seq, casn1.SEQUENCE) || !seq.ReadASN1Integer(&version) || !seq.ReadASN1Integer(n) || !seq.ReadASN1Integer(&e) {
		return nil
	}
	if n.Sign() <= 0 || e < 3 {
		return nil
	}
	return &rsa.PublicKey{N: n, E: e}
}

// pkcs8RSA reports whether der is a PKCS#8 RSA private key, and returns the
// PKCS#1 key inside it.
func pkcs8RSA(der []byte) ([]byte, bool) {
	in := cryptobyte.String(der)
	var seq, alg, key cryptobyte.String
	var version int
	var oid encasn1.ObjectIdentifier
	if !in.ReadASN1(&seq, casn1.SEQUENCE) || !seq.ReadASN1Integer(&version) || !seq.ReadASN1(&alg, casn1.SEQUENCE) ||
		!alg.ReadASN1ObjectIdentifier(&oid) || !oid.Equal(oidRSA) || !seq.ReadASN1(&key, casn1.OCTET_STRING) {
		return nil, false
	}
	return key, true
}

// parseOpenSSH describes an OpenSSH private key from the public key stored
// unencrypted in its header. The private part is never parsed: validating it
// costs time a crafted file chooses.
func parseOpenSSH(b *pem.Block) KeyInfo {
	ki := KeyInfo{Kind: KindPrivateKey}
	cipher, blob := openSSHHeader(b.Bytes)
	ki.Encrypted = cipher != "" && cipher != "none"
	if k, ok := dssPublicKey(blob); ok {
		enc := ki.Encrypted
		ki = fromPub(KindPrivateKey, k)
		ki.Encrypted = enc
		return ki
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return ki
	}
	if cp, ok := pub.(ssh.CryptoPublicKey); ok {
		d := describePub(cp.CryptoPublicKey())
		ki.Algorithm, ki.KeySize, ki.Curve = d.alg, d.size, d.curve
	}
	ki.Fingerprint = ssh.FingerprintSHA256(pub)
	return ki
}

// ParseAuthorizedKeys parses authorized_keys, known_hosts and *.pub lines.
// Lines that are not SSH public keys are ignored.
func ParseAuthorizedKeys(data []byte) []KeyInfo {
	var out []KeyInfo
	for n, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if ki, ok := parseSSHLine(line); ok {
			ki.Line = n + 1
			out = append(out, ki)
		}
	}
	return out
}

func parseSSHLine(line []byte) (ki KeyInfo, ok bool) {
	defer func() {
		if recover() != nil {
			ki, ok = KeyInfo{}, false
		}
	}()
	key, _, _, _, err := ssh.ParseAuthorizedKey(line)
	if err != nil {
		_, _, k2, _, _, err2 := ssh.ParseKnownHosts(line)
		if err2 != nil {
			return dssLine(line)
		}
		key = k2
	}
	fp := ssh.FingerprintSHA256(key)
	if c, isCert := key.(*ssh.Certificate); isCert {
		key = c.Key
		fp = ssh.FingerprintSHA256(key)
	}
	ki = KeyInfo{Kind: KindSSHPublicKey, Fingerprint: fp}
	if cp, isCP := key.(ssh.CryptoPublicKey); isCP {
		d := describePub(cp.CryptoPublicKey())
		ki.Algorithm, ki.KeySize, ki.Curve = d.alg, d.size, d.curve
	}
	return ki, true
}
