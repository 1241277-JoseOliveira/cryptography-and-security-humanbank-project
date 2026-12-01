package com.humanchain.issuer;

import com.humanchain.util.Hashing;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Objects;

/**
 * Pedagogical Chaum RSA Blind Signature implementation using {@link BigInteger}.
 *
 * <p><strong>Pedagogical Notice:</strong> Uses textbook RSA modular exponentiation without padding
 * (e.g. PSS), hashing the credential payload with SHA-256 prior to blinding as specified by the
 * project requirements. Key pairs are generated via the standard JDK {@link KeyPairGenerator}
 * and blinding factors use {@link SecureRandom}. Not intended for production use without
 * standardized padding/FDH (such as RFC 9474 RSA Blind Signatures).
 */
public final class RsaBlindSignature {

    public static final int DEFAULT_KEY_SIZE_BITS = 2048;
    private static final String CREDENTIAL_DOMAIN_PREFIX = "humanchain:credential:v1:";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public record RsaKeyPair(RsaPublicKey publicKey, RsaPrivateKey privateKey) {}

    public record BlindedRequest(BigInteger blindedMessage, BigInteger blindingFactor) {}

    private RsaBlindSignature() {}

    public static RsaKeyPair generateKeyPair() {
        return generateKeyPair(DEFAULT_KEY_SIZE_BITS);
    }

    public static RsaKeyPair generateKeyPair(int keySizeBits) {
        if (keySizeBits < 1024) {
            throw new IllegalArgumentException("RSA key size must be at least 1024 bits.");
        }
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(keySizeBits, SECURE_RANDOM);
            KeyPair pair = generator.generateKeyPair();
            return new RsaKeyPair(
                    RsaPublicKey.from((RSAPublicKey) pair.getPublic()),
                    RsaPrivateKey.from((RSAPrivateKey) pair.getPrivate()));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA KeyPairGenerator not available", e);
        }
    }

    /**
     * Hashes the credential payload with SHA-256 and maps it to a positive integer {@code < n}.
     */
    public static BigInteger hashCredential(String credentialPayload, BigInteger modulus) {
        Objects.requireNonNull(credentialPayload, "credentialPayload");
        Objects.requireNonNull(modulus, "modulus");
        if (credentialPayload.isBlank()) {
            throw new IllegalArgumentException("credentialPayload cannot be blank");
        }
        byte[] digest = Hashing.sha256Bytes(CREDENTIAL_DOMAIN_PREFIX + credentialPayload);
        BigInteger m = new BigInteger(1, digest);
        if (m.signum() <= 0 || m.compareTo(modulus) >= 0) {
            throw new IllegalStateException("Hashed credential out of valid RSA range.");
        }
        return m;
    }

    /**
     * User step: generates a cryptographically random blinding factor {@code r} coprime to {@code n}
     * and computes {@code m' = H(credential) * r^e mod n}.
     */
    public static BlindedRequest blind(String credentialPayload, RsaPublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey");
        BigInteger n = publicKey.modulus();
        BigInteger e = publicKey.publicExponent();
        BigInteger m = hashCredential(credentialPayload, n);

        BigInteger r = randomCoprime(n);
        BigInteger blinded = m.multiply(r.modPow(e, n)).mod(n);
        return new BlindedRequest(blinded, r);
    }

    /**
     * Issuer step: signs the blinded message {@code s' = (m')^d mod n} without seeing {@code m}.
     */
    public static BigInteger blindSign(BigInteger blindedMessage, RsaPrivateKey privateKey) {
        Objects.requireNonNull(blindedMessage, "blindedMessage");
        Objects.requireNonNull(privateKey, "privateKey");
        BigInteger n = privateKey.modulus();
        BigInteger d = privateKey.privateExponent();

        if (!isValidGroupElement(blindedMessage, n)) {
            throw new IllegalArgumentException("Invalid blinded message value.");
        }
        return blindedMessage.modPow(d, n);
    }

    /**
     * User step: removes the blinding factor {@code s = s' * r^-1 mod n}.
     */
    public static SignedCredential unblind(
            String credentialPayload,
            BigInteger blindSignature,
            BigInteger blindingFactor,
            RsaPublicKey publicKey) {
        Objects.requireNonNull(credentialPayload, "credentialPayload");
        Objects.requireNonNull(blindSignature, "blindSignature");
        Objects.requireNonNull(blindingFactor, "blindingFactor");
        Objects.requireNonNull(publicKey, "publicKey");

        BigInteger n = publicKey.modulus();
        if (!isValidGroupElement(blindSignature, n)) {
            throw new IllegalArgumentException("Invalid blind signature value.");
        }
        BigInteger rInv = blindingFactor.modInverse(n);
        BigInteger signature = blindSignature.multiply(rInv).mod(n);
        return new SignedCredential(credentialPayload, signature);
    }

    /**
     * Verifier step: checks {@code s^e mod n == H(credential)} using constant-time byte comparison.
     */
    public static boolean verify(SignedCredential credential, RsaPublicKey publicKey) {
        if (credential == null || publicKey == null || credential.payload().isBlank()) {
            return false;
        }
        BigInteger n = publicKey.modulus();
        BigInteger e = publicKey.publicExponent();
        BigInteger signature = credential.signature();
        if (!isValidGroupElement(signature, n)) {
            return false;
        }

        BigInteger expected = hashCredential(credential.payload(), n);
        BigInteger recovered = signature.modPow(e, n);

        int byteLength = (n.bitLength() + 7) / 8;
        return Hashing.constantTimeEquals(
                toFixedLengthUnsigned(expected, byteLength),
                toFixedLengthUnsigned(recovered, byteLength));
    }

    private static BigInteger randomCoprime(BigInteger modulus) {
        BigInteger r;
        int bitLength = modulus.bitLength();
        do {
            r = new BigInteger(bitLength, SECURE_RANDOM).mod(modulus);
        } while (r.compareTo(BigInteger.ONE) <= 0 || !r.gcd(modulus).equals(BigInteger.ONE));
        return r;
    }

    private static boolean isValidGroupElement(BigInteger value, BigInteger modulus) {
        return value.compareTo(BigInteger.ONE) > 0
                && value.compareTo(modulus.subtract(BigInteger.ONE)) < 0;
    }

    private static byte[] toFixedLengthUnsigned(BigInteger value, int length) {
        byte[] raw = value.toByteArray();
        byte[] out = new byte[length];
        int copyStart = (raw.length > 0 && raw[0] == 0) ? 1 : 0;
        int copyLen = raw.length - copyStart;
        if (copyLen > length) {
            throw new IllegalArgumentException("Value exceeds fixed byte length.");
        }
        System.arraycopy(raw, copyStart, out, length - copyLen, copyLen);
        return out;
    }
}

