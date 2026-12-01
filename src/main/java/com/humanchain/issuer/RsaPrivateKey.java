package com.humanchain.issuer;

import java.math.BigInteger;
import java.security.interfaces.RSAPrivateKey;
import java.util.Objects;

/**
 * RSA private key parameters (modulus n, private exponent d) held exclusively by the issuer.
 */
public record RsaPrivateKey(BigInteger modulus, BigInteger privateExponent) {

    public RsaPrivateKey {
        Objects.requireNonNull(modulus, "modulus");
        Objects.requireNonNull(privateExponent, "privateExponent");
    }

    public static RsaPrivateKey from(RSAPrivateKey key) {
        Objects.requireNonNull(key, "key");
        return new RsaPrivateKey(key.getModulus(), key.getPrivateExponent());
    }
}

