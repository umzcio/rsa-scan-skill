package keyparse

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA keys must still be recognized
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
)

// golang.org/x/crypto/ssh no longer parses ssh-dss keys, so DSA keys in SSH
// formats are read here: only far enough to report the key size and the
// OpenSSH fingerprint.

const dssType = "ssh-dss"

// sshString reads one length-prefixed SSH wire-format string.
func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// dssPublicKey parses an ssh-dss public key blob: the type name, then the
// mpints p, q, g and y.
func dssPublicKey(blob []byte) (*dsa.PublicKey, bool) {
	typ, rest, ok := sshString(blob)
	if !ok || string(typ) != dssType {
		return nil, false
	}
	var ints [4]*big.Int
	for i := range ints {
		var v []byte
		if v, rest, ok = sshString(rest); !ok || len(v) == 0 || v[0]&0x80 != 0 {
			return nil, false
		}
		ints[i] = new(big.Int).SetBytes(v)
	}
	k := &dsa.PublicKey{Parameters: dsa.Parameters{P: ints[0], Q: ints[1], G: ints[2]}, Y: ints[3]}
	if k.P.Sign() == 0 {
		return nil, false
	}
	return k, true
}

func marshalDSS(k *dsa.PublicKey) []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte(dssType))
	for _, n := range []*big.Int{k.P, k.Q, k.G, k.Y} {
		v := n.Bytes()
		if len(v) > 0 && v[0]&0x80 != 0 {
			v = append([]byte{0}, v...)
		}
		put(v)
	}
	return b
}

func dssFingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// dssLine reads an ssh-dss key from an authorized_keys, known_hosts or .pub
// line: the base64 field after the "ssh-dss" field.
func dssLine(line []byte) (KeyInfo, bool) {
	f := bytes.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		if string(f[i]) != dssType {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(string(f[i+1]))
		if err != nil {
			return KeyInfo{}, false
		}
		k, ok := dssPublicKey(blob)
		if !ok {
			return KeyInfo{}, false
		}
		return KeyInfo{Kind: KindSSHPublicKey, Algorithm: "DSA", KeySize: k.P.BitLen(), Fingerprint: dssFingerprint(blob)}, true
	}
	return KeyInfo{}, false
}

// openSSHHeader returns the cipher name and the first public key of an
// "openssh-key-v1" private key file. Both are stored unencrypted ahead of
// the private part.
func openSSHHeader(der []byte) (cipher string, pub []byte) {
	rest, ok := bytes.CutPrefix(der, []byte("openssh-key-v1\x00"))
	if !ok {
		return "", nil
	}
	var c []byte
	if c, rest, ok = sshString(rest); !ok {
		return "", nil
	}
	for range 2 { // KDF name, KDF options
		if _, rest, ok = sshString(rest); !ok {
			return string(c), nil
		}
	}
	if len(rest) < 4 || binary.BigEndian.Uint32(rest) == 0 {
		return string(c), nil
	}
	pub, _, _ = sshString(rest[4:])
	return string(c), pub
}

// parseDSAPrivateDER reads an OpenSSL "DSA PRIVATE KEY": a sequence of
// version, p, q, g, y and x.
func parseDSAPrivateDER(der []byte) *dsa.PrivateKey {
	var k struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}
	if rest, err := asn1.Unmarshal(der, &k); err != nil || len(rest) != 0 || k.P == nil || k.P.Sign() <= 0 {
		return nil
	}
	return &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y}, X: k.X}
}
