let key = RsaPrivateKey::new(&mut rng, 2048)?;
use p256::ecdsa::SigningKey;
use p384::ecdh::EphemeralSecret;
use x25519_dalek::StaticSecret;
use ed25519_dalek::SigningKey;
let kp = ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, p);
