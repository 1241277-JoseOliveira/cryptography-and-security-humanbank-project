package com.humanchain.issuer;

import java.math.BigInteger;
import java.security.interfaces.RSAPublicKey;
import java.util.Objects;

/**
 * RSA public key parameters (modulus n, public exponent e) used for blinding and verification.
 */
public record RsaPublicKey(BigInteger modulus, BigInteger publicExponent) {

    public RsaPublicKey {
        Objects.requireNonNull(modulus, "modulus");
        Objects.requireNonNull(publicExponent, "publicExponent");
    }

    public static RsaPublicKey from(RSAPublicKey key) {
        Objects.requireNonNull(key, "key");
        return new RsaPublicKey(key.getModulus(), key.getPublicExponent());
    }
}

