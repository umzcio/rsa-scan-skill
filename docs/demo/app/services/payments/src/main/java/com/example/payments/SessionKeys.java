package com.example.payments;

import java.security.*;
import javax.crypto.KeyAgreement;

final class SessionKeys {
    KeyPair ephemeral() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
        return g.generateKeyPair();
    }

    byte[] agree(PrivateKey mine, PublicKey theirs) throws GeneralSecurityException {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(mine);
        ka.doPhase(theirs, true);
        return ka.generateSecret();
    }

    Signature receiptSigner() throws GeneralSecurityException {
        return Signature.getInstance("SHA256withRSA");
    }
}
