package com.humanchain.issuer;

import java.math.BigInteger;
import java.util.Objects;

/**
 * Unblinded credential issued to a verified human, carrying the issuer's RSA signature.
 */
public record SignedCredential(String payload, BigInteger signature) {

    public SignedCredential {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(signature, "signature");
        if (payload.isBlank()) {
            throw new IllegalArgumentException("payload cannot be blank");
        }
    }

    public String signatureHex() {
        return signature.toString(16);
    }
}

