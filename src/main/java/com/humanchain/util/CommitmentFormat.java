package com.humanchain.util;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Shared canonical encoding and commitment derivation helpers used across wallet, chain,
 * revocation, and application verification modules.
 *
 * <p>Commitment format:
 * {@code SHA-256("humanchain:commitment:v2:" || len(identityPubKey) || identityPubKey || revocationHash)}
 * Binding both the Ed25519 identity public key and the revocation hash into the commitment enables:
 * <ul>
 *   <li>proof of possession during application registration without revealing the wallet secret;</li>
 *   <li>authenticated self-revocation with no separate unauthenticated binding step.</li>
 * </ul>
 */
public final class CommitmentFormat {

    private static final byte[] COMMITMENT_V2_PREFIX =
            "humanchain:commitment:v2:".getBytes(StandardCharsets.UTF_8);
    private static final byte[] REVOKE_HASH_PREFIX =
            "humanchain:revoke-hash:v1:".getBytes(StandardCharsets.UTF_8);
    private static final byte[] REGISTRATION_DOMAIN_PREFIX =
            "humanchain:register:v1".getBytes(StandardCharsets.UTF_8);

    private CommitmentFormat() {}

    /**
     * Computes the public revocation commitment hash from a private {@code revocationSecret}.
     */
    public static String computeRevocationHash(byte[] revocationSecret) {
        Objects.requireNonNull(revocationSecret, "revocationSecret");
        if (revocationSecret.length == 0) {
            throw new IllegalArgumentException("revocationSecret cannot be empty.");
        }
        byte[] input = new byte[REVOKE_HASH_PREFIX.length + revocationSecret.length];
        System.arraycopy(REVOKE_HASH_PREFIX, 0, input, 0, REVOKE_HASH_PREFIX.length);
        System.arraycopy(revocationSecret, 0, input, REVOKE_HASH_PREFIX.length, revocationSecret.length);
        return HexFormat.of().formatHex(Hashing.sha256Bytes(input));
    }

    /**
     * Computes the v2 commitment binding the wallet's Ed25519 identity public key and revocation hash.
     */
    public static String computeCommitment(PublicKey identityPublicKey, String revocationHash) {
        Objects.requireNonNull(identityPublicKey, "identityPublicKey");
        if (!isEd25519PublicKey(identityPublicKey)) {
            throw new IllegalArgumentException(
                    "Identity public key must be Ed25519 (found: " + identityPublicKey.getAlgorithm() + ").");
        }
        if (revocationHash == null || revocationHash.isBlank()) {
            throw new IllegalArgumentException("revocationHash cannot be null or blank.");
        }
        byte[] pubKeyBytes = identityPublicKey.getEncoded();
        if (pubKeyBytes == null || pubKeyBytes.length == 0) {
            throw new IllegalArgumentException("Identity public key encoding cannot be empty.");
        }
        byte[] revocationHashBytes = revocationHash.getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.write(COMMITMENT_V2_PREFIX);
            dos.writeInt(pubKeyBytes.length);
            dos.write(pubKeyBytes);
            dos.writeInt(revocationHashBytes.length);
            dos.write(revocationHashBytes);
            dos.flush();
            return HexFormat.of().formatHex(Hashing.sha256Bytes(baos.toByteArray()));
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize commitment bytes.", e);
        }
    }

    /**
     * Length-prefixed canonical bytes signed by the wallet's identity key when registering on an app.
     */
    public static byte[] canonicalRegistrationBytes(
            String appId,
            byte[] registrationNonce,
            String nullifier,
            PublicKey authPublicKey,
            String revocationHash) {
        Objects.requireNonNull(appId, "appId");
        Objects.requireNonNull(registrationNonce, "registrationNonce");
        Objects.requireNonNull(nullifier, "nullifier");
        Objects.requireNonNull(authPublicKey, "authPublicKey");
        Objects.requireNonNull(revocationHash, "revocationHash");

        byte[] authPubBytes = authPublicKey.getEncoded();
        if (authPubBytes == null || authPubBytes.length == 0) {
            throw new IllegalArgumentException("Application public key encoding cannot be empty.");
        }

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            writeBytes(dos, REGISTRATION_DOMAIN_PREFIX);
            writeBytes(dos, appId.getBytes(StandardCharsets.UTF_8));
            writeBytes(dos, registrationNonce);
            writeBytes(dos, nullifier.getBytes(StandardCharsets.UTF_8));
            writeBytes(dos, authPubBytes);
            writeBytes(dos, revocationHash.getBytes(StandardCharsets.UTF_8));
            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize canonical registration bytes.", e);
        }
    }

    public static boolean isEd25519PublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            return false;
        }
        String alg = publicKey.getAlgorithm();
        return "EdDSA".equalsIgnoreCase(alg) || "Ed25519".equalsIgnoreCase(alg);
    }

    private static void writeBytes(DataOutputStream dos, byte[] data) throws IOException {
        dos.writeInt(data.length);
        dos.write(data);
    }
}
