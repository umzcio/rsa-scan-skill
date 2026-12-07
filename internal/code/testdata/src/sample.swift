let a = P256.Signing.PrivateKey()
let b = P384.KeyAgreement.PrivateKey()
let c = Curve25519.Signing.PrivateKey()
let d = Curve25519.KeyAgreement.PrivateKey()
let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 4096]
