package keyparse

import (
	"crypto/dsa" //nolint:staticcheck // DSA keys must still be recognized
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func mustCert(t *testing.T, pub, priv any, cn string, ca bool, sig x509.SignatureAlgorithm) []byte {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour).Truncate(time.Second),
		IsCA:                  ca,
		BasicConstraintsValid: true,
		DNSNames:              []string{cn},
		SignatureAlgorithm:    sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func one(t *testing.T, data []byte) KeyInfo {
	t.Helper()
	infos, err := ParseBytes(data)
	if err != nil || len(infos) != 1 {
		t.Fatalf("ParseBytes: %v, %d infos", err, len(infos))
	}
	return infos[0]
}

func TestCertRSA2048(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der := mustCert(t, &k.PublicKey, k, "rsa.example.com", true, x509.SHA256WithRSA)
	for name, data := range map[string][]byte{"pem": pemOf("CERTIFICATE", der), "der": der} {
		ki := one(t, data)
		if ki.Kind != KindCertificate || ki.Algorithm != "RSA" || ki.KeySize != 2048 {
			t.Errorf("%s: %+v", name, ki)
		}
		if !strings.Contains(ki.Subject, "rsa.example.com") || ki.NotAfter.IsZero() || !ki.IsCA {
			t.Errorf("%s: subject/notafter/ca: %+v", name, ki)
		}
		if ki.SigAlgorithm != "SHA256-RSA" || len(ki.SANs) != 1 || ki.Fingerprint == "" {
			t.Errorf("%s: sig/sans/fp: %+v", name, ki)
		}
	}
}

func TestCertECDSAP384(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ki := one(t, pemOf("CERTIFICATE", mustCert(t, &k.PublicKey, k, "ec.example.com", false, x509.ECDSAWithSHA384)))
	if ki.Algorithm != "ECDSA" || ki.Curve != "P-384" || ki.IsCA {
		t.Errorf("%+v", ki)
	}
}

func TestPKCS8Ed25519PrivateKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	ki := one(t, pemOf("PRIVATE KEY", der))
	sp, _ := ssh.NewPublicKey(pub)
	if ki.Kind != KindPrivateKey || ki.Algorithm != "EdDSA" || ki.Curve != "Ed25519" {
		t.Errorf("%+v", ki)
	}
	if ki.Fingerprint != ssh.FingerprintSHA256(sp) {
		t.Errorf("fingerprint %q", ki.Fingerprint)
	}
}

func TestPKCS8X25519AndPublicKeys(t *testing.T) {
	// X25519 via PKIX public key.
	xpriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	xk := xpriv.PublicKey()
	der, _ := x509.MarshalPKIXPublicKey(xk)
	ki := one(t, pemOf("PUBLIC KEY", der))
	if ki.Kind != KindPublicKey || ki.Algorithm != "X25519" || ki.Curve != "X25519" || ki.Fingerprint == "" {
		t.Errorf("%+v", ki)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1, _ := x509.MarshalECPrivateKey(ek)
	ki = one(t, pemOf("EC PRIVATE KEY", sec1))
	if ki.Algorithm != "ECDSA" || ki.Curve != "P-256" {
		t.Errorf("%+v", ki)
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)
	ki = one(t, pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk)))
	if ki.Algorithm != "RSA" || ki.KeySize != 3072 {
		t.Errorf("%+v", ki)
	}
}

func TestEncryptedOpenSSHKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	ki := one(t, pem.EncodeToMemory(blk))
	sp, _ := ssh.NewPublicKey(pub)
	if !ki.Encrypted || ki.Kind != KindPrivateKey {
		t.Fatalf("%+v", ki)
	}
	if ki.Algorithm != "EdDSA" || ki.Fingerprint != ssh.FingerprintSHA256(sp) {
		t.Errorf("public section not used: %+v", ki)
	}
}

func TestUnencryptedOpenSSHKey(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	blk, _ := ssh.MarshalPrivateKey(k, "")
	ki := one(t, pem.EncodeToMemory(blk))
	if ki.Encrypted || ki.Algorithm != "RSA" || ki.KeySize != 2048 {
		t.Errorf("%+v", ki)
	}
}

func TestLegacyEncryptedPEM(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	blk, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k), []byte("pw"), x509.PEMCipherAES128) //nolint:staticcheck
	if err != nil {
		t.Fatal(err)
	}
	ki := one(t, pem.EncodeToMemory(blk))
	if !ki.Encrypted || ki.Algorithm != "RSA" || ki.Kind != KindPrivateKey {
		t.Errorf("%+v", ki)
	}
}

func TestAuthorizedKeysLines(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 3072)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var sb strings.Builder
	sb.WriteString("# a comment\n\n")
	for i, k := range []any{&rk.PublicKey, &ek.PublicKey, pub} {
		sp, err := ssh.NewPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		pre := ""
		if i == 0 {
			pre = `command="/bin/true",no-pty `
		}
		sb.WriteString(pre + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sp))) + " user@host comment\n")
	}
	infos := ParseAuthorizedKeys([]byte(sb.String()))
	if len(infos) != 3 {
		t.Fatalf("got %d: %+v", len(infos), infos)
	}
	want := []struct {
		alg, curve string
		size       int
	}{{"RSA", "", 3072}, {"ECDSA", "P-256", 256}, {"EdDSA", "Ed25519", 256}}
	for i, w := range want {
		g := infos[i]
		if g.Kind != KindSSHPublicKey || g.Algorithm != w.alg || g.Curve != w.curve || g.KeySize != w.size || g.Fingerprint == "" {
			t.Errorf("line %d: %+v", i, g)
		}
	}
	// ParseBytes accepts the same text, and known_hosts lines.
	if got, err := ParseBytes([]byte(sb.String())); err != nil || len(got) != 3 {
		t.Errorf("ParseBytes: %v %d", err, len(got))
	}
	sp, _ := ssh.NewPublicKey(pub)
	kh := "example.com,10.0.0.1 " + string(ssh.MarshalAuthorizedKey(sp))
	if got := ParseAuthorizedKeys([]byte(kh)); len(got) != 1 || got[0].Algorithm != "EdDSA" {
		t.Errorf("known_hosts: %+v", got)
	}
}

func TestMalformedInputsNoPanic(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	full := pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k))
	random := make([]byte, 1024)
	rand.Read(random)
	badCert := pemOf("CERTIFICATE", []byte("not a cert"))
	badKey := pemOf("PRIVATE KEY", []byte("garbage"))
	for name, in := range map[string][]byte{
		"truncated": full[:len(full)/2], "random": random, "empty": nil, "nil-ish": {},
		"badcert": badCert, "badkey": badKey, "ssh-garbage": []byte("ssh-rsa AAAA\n"),
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: panic %v", name, r)
				}
			}()
			infos, err := ParseBytes(in)
			if err == nil && len(infos) > 0 && name != "badkey" {
				t.Errorf("%s: expected error or empty, got %+v", name, infos)
			}
		}()
	}
}

func TestTooLarge(t *testing.T) {
	big := make([]byte, MaxFileSize+1)
	if _, err := ParseBytes(big); err != ErrTooLarge {
		t.Errorf("err = %v", err)
	}
}

func TestMultiBlockAndUnknownKinds(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	der := mustCert(t, &k.PublicKey, k, "multi", false, x509.ECDSAWithSHA512)
	data := append(pemOf("CERTIFICATE", der), pemOf("DH PARAMETERS", []byte("x"))...)
	data = append(data, pemOf("CERTIFICATE", der)...)
	infos, err := ParseBytes(data)
	if err != nil || len(infos) != 2 || infos[0].Curve != "P-521" {
		t.Errorf("%v %+v", err, infos)
	}
}

func TestNoPrivateBytesInOutput(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	rsaDER := x509.MarshalPKCS1PrivateKey(rk)
	ecDER, _ := x509.MarshalECPrivateKey(ek)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edk)
	osshBlk, _ := ssh.MarshalPrivateKey(edk, "")
	pw, _ := ssh.MarshalPrivateKeyWithPassphrase(rk, "", []byte("pw"))
	legacy, _ := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", rsaDER, []byte("pw"), x509.PEMCipherAES256) //nolint:staticcheck

	cases := map[string][]byte{
		"rsa": pemOf("RSA PRIVATE KEY", rsaDER), "ec": pemOf("EC PRIVATE KEY", ecDER),
		"ed": pemOf("PRIVATE KEY", edDER), "openssh": pem.EncodeToMemory(osshBlk),
		"openssh-enc": pem.EncodeToMemory(pw), "legacy-enc": pem.EncodeToMemory(legacy),
	}
	for name, data := range cases {
		blk, _ := pem.Decode(data)
		infos, err := ParseBytes(data)
		if err != nil || len(infos) != 1 {
			t.Fatalf("%s: %v %d", name, err, len(infos))
		}
		out := fmt.Sprintf("%+v %#v", infos, infos)
		if strings.Contains(out, "PRIVATE KEY-----") {
			t.Errorf("%s: PEM header leaked", name)
		}
		body := base64Body(data)
		if len(body) > 40 && strings.Contains(out, body[:40]) {
			t.Errorf("%s: base64 body leaked", name)
		}
		for i := 0; i+16 <= len(blk.Bytes); i++ {
			if strings.Contains(out, string(blk.Bytes[i:i+16])) {
				t.Fatalf("%s: 16-byte run of key bytes at %d leaked", name, i)
			}
		}
	}
}

func base64Body(p []byte) string {
	var sb strings.Builder
	for _, l := range strings.Split(string(p), "\n") {
		if l != "" && !strings.HasPrefix(l, "-----") && !strings.Contains(l, ":") {
			sb.WriteString(l)
		}
	}
	return sb.String()
}

func TestMLDSA(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	ki := one(t, pemOf("PUBLIC KEY", der))
	if ki.Algorithm != "ML-DSA" || ki.KeySize != 65 {
		t.Errorf("%+v", ki)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(sk)
	if err != nil {
		t.Fatal(err)
	}
	if ki := one(t, pemOf("PRIVATE KEY", pk)); ki.Algorithm != "ML-DSA" || ki.KeySize != 65 || ki.Fingerprint == "" {
		t.Errorf("%+v", ki)
	}
}

// TestNoPrivateBytesInErrors feeds damaged private keys and checks that
// neither the results nor the error text carry any of the key's bytes.
func TestNoPrivateBytesInErrors(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	rsaDER := x509.MarshalPKCS1PrivateKey(rk)
	ecDER, _ := x509.MarshalECPrivateKey(ek)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edk)
	osshBlk, _ := ssh.MarshalPrivateKey(edk, "")
	ders := map[string]*pem.Block{
		"rsa": {Type: "RSA PRIVATE KEY", Bytes: rsaDER}, "ec": {Type: "EC PRIVATE KEY", Bytes: ecDER},
		"pkcs8": {Type: "PRIVATE KEY", Bytes: edDER}, "openssh": osshBlk,
		"cert-with-key": {Type: "CERTIFICATE", Bytes: rsaDER},
		"pub-with-key":  {Type: "PUBLIC KEY", Bytes: ecDER},
	}
	for name, blk := range ders {
		for _, cut := range []int{7, len(blk.Bytes) / 2, len(blk.Bytes) - 3} {
			bad := &pem.Block{Type: blk.Type, Bytes: append([]byte{}, blk.Bytes[:cut]...)}
			flip := &pem.Block{Type: blk.Type, Bytes: append([]byte{}, blk.Bytes...)}
			flip.Bytes[cut] ^= 0xff
			for _, b := range []*pem.Block{bad, flip} {
				infos, err := ParseBytes(pem.EncodeToMemory(b))
				out := fmt.Sprintf("%+v %#v", infos, infos)
				if err != nil {
					out += " " + err.Error()
				}
				b64 := base64Body(pem.EncodeToMemory(blk))
				for i := 0; i+16 <= len(blk.Bytes); i++ {
					if strings.Contains(out, string(blk.Bytes[i:i+16])) {
						t.Fatalf("%s/%d: 16-byte run of key bytes leaked: %s", name, cut, out)
					}
				}
				for i := 0; i+8 <= len(b64); i++ {
					if strings.Contains(out, b64[i:i+8]) {
						t.Fatalf("%s/%d: base64 run leaked: %s", name, cut, out)
					}
				}
			}
		}
	}
}

func TestEncryptedPKCS8(t *testing.T) {
	ki := one(t, pemOf("ENCRYPTED PRIVATE KEY", []byte("opaque ciphertext")))
	if ki.Kind != KindPrivateKey || !ki.Encrypted || ki.Algorithm != "" {
		t.Errorf("%+v", ki)
	}
}

func TestDSAPrivateKeyBlock(t *testing.T) {
	ki := one(t, pemOf("DSA PRIVATE KEY", []byte("not parsed")))
	if ki.Kind != KindPrivateKey || ki.Algorithm != "DSA" || ki.Encrypted {
		t.Errorf("%+v", ki)
	}
}

func TestSSHCertificateLine(t *testing.T) {
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(caPriv)
	if err != nil {
		t.Fatal(err)
	}
	uk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	upub, _ := ssh.NewPublicKey(&uk.PublicKey)
	cert := &ssh.Certificate{Key: upub, CertType: ssh.UserCert, KeyId: "u", ValidPrincipals: []string{"u"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	infos := ParseAuthorizedKeys(ssh.MarshalAuthorizedKey(cert))
	if len(infos) != 1 || infos[0].Algorithm != "ECDSA" || infos[0].Curve != "P-384" ||
		infos[0].Fingerprint != ssh.FingerprintSHA256(upub) {
		t.Errorf("%+v", infos)
	}
}

func TestAuthorizedKeysLineNumbers(t *testing.T) {
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(edk.Public())
	line := ssh.MarshalAuthorizedKey(sp)
	data := append(append([]byte("# comment\n\n"), line...), append([]byte("garbage\n"), line...)...)
	infos := ParseAuthorizedKeys(data)
	if len(infos) != 2 || infos[0].Line != 3 || infos[1].Line != 5 {
		t.Errorf("%+v", infos)
	}
}

// x/crypto/ssh no longer reads ssh-dss, so a DSA host key and its .pub must be
// read here, with the size of p and the OpenSSH fingerprint.
func TestDSAInSSHFormats(t *testing.T) {
	p := new(big.Int).Lsh(big.NewInt(1), 1023)
	p.Add(p, big.NewInt(0x1234567))
	pub := &dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: big.NewInt(0xfedcba9), G: big.NewInt(2)}, Y: big.NewInt(0x7654321)}
	blob := marshalDSS(pub)
	fp := dssFingerprint(blob)

	line := "ssh-dss " + base64.StdEncoding.EncodeToString(blob) + " root@host\n"
	if ki := one(t, []byte(line)); ki.Kind != KindSSHPublicKey || ki.Algorithm != "DSA" || ki.KeySize != 1024 || ki.Fingerprint != fp {
		t.Errorf(".pub line: %+v", ki)
	}

	var v1 []byte
	put := func(v []byte) { v1 = binary.BigEndian.AppendUint32(v1, uint32(len(v))); v1 = append(v1, v...) }
	v1 = append(v1, "openssh-key-v1\x00"...)
	put([]byte("none"))
	put([]byte("none"))
	put(nil)
	v1 = binary.BigEndian.AppendUint32(v1, 1)
	put(blob)
	put([]byte("private part, not read"))
	if ki := one(t, pemOf("OPENSSH PRIVATE KEY", v1)); ki.Kind != KindPrivateKey || ki.Algorithm != "DSA" || ki.KeySize != 1024 || ki.Fingerprint != fp {
		t.Errorf("openssh private key: %+v", ki)
	}

	der, err := asn1.Marshal(struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, pub.P, pub.Q, pub.G, pub.Y, big.NewInt(5)})
	if err != nil {
		t.Fatal(err)
	}
	if ki := one(t, pemOf("DSA PRIVATE KEY", der)); ki.Algorithm != "DSA" || ki.KeySize != 1024 || ki.Fingerprint != fp {
		t.Errorf("DSA PRIVATE KEY: %+v", ki)
	}

	for _, bad := range []string{"ssh-dss AAAA", "ssh-dss !!!", "ssh-dss " + base64.StdEncoding.EncodeToString(blob[:20])} {
		if infos, _ := ParseBytes([]byte(bad)); len(infos) != 0 {
			t.Errorf("%q parsed: %+v", bad, infos)
		}
	}
}

// A private key whose primes are huge must not cost more than reading it:
// only the modulus and public exponent are looked at, in every container.
func TestOversizedRSAPrivateKeyIsCheap(t *testing.T) {
	huge := new(big.Int).Lsh(big.NewInt(1), 200_000) // a 200,000-bit "prime"
	huge.Add(huge, big.NewInt(1))
	n := new(big.Int).Mul(huge, huge)
	pkcs1, err := asn1.Marshal(struct {
		Version int
		N       *big.Int
		E       int
		D, P, Q *big.Int
	}{0, n, 65537, huge, huge, huge}) // no CRT values: the parser would derive them
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := asn1.Marshal(struct {
		Version int
		Alg     pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: oidRSA, Parameters: asn1.NullRawValue}, pkcs1})
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string][]byte{"PKCS#1": pemOf("RSA PRIVATE KEY", pkcs1), "PKCS#8": pemOf("PRIVATE KEY", pkcs8)} {
		start := time.Now()
		ki := one(t, block)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		if ki.Kind != KindPrivateKey || ki.Algorithm != "RSA" || ki.KeySize != n.BitLen() {
			t.Errorf("%s: %+v", name, ki)
		}
	}
}

// Ordinary RSA keys keep their size and fingerprint in both containers.
func TestRSAPrivateKeyContainersAgree(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sp, _ := ssh.NewPublicKey(&key.PublicKey)
	want := ssh.FingerprintSHA256(sp)
	p8, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, block := range map[string][]byte{"PKCS#1": pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), "PKCS#8": pemOf("PRIVATE KEY", p8)} {
		if ki := one(t, block); ki.Algorithm != "RSA" || ki.KeySize != 2048 || ki.Fingerprint != want {
			t.Errorf("%s: %+v", name, ki)
		}
	}
}
