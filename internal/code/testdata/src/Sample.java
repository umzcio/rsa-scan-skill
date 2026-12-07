import java.security.*;
KeyPairGenerator.getInstance("RSA").initialize(2048);
KeyPairGenerator g = KeyPairGenerator.getInstance("EC"); g.initialize(new ECGenParameterSpec("secp256r1"));
KeyAgreement ka = KeyAgreement.getInstance("ECDH");
Signature s = Signature.getInstance("SHA256withRSA");
Signature t = Signature.getInstance("SHA256withECDSA");
