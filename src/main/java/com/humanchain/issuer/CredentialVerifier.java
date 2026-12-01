package com.humanchain.issuer;

/**
 * Application-side verifier checking that a presented credential carries a valid signature
 * from the expected trusted issuer (US-10).
 */
public final class CredentialVerifier {

    private CredentialVerifier() {}

    public static boolean verify(SignedCredential credential, RsaPublicKey expectedIssuerPublicKey) {
        return RsaBlindSignature.verify(credential, expectedIssuerPublicKey);
    }
}

