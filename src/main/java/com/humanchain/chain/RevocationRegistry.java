package com.humanchain.chain;

import com.humanchain.util.Hashing;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Anonymous revocation registry allowing a credential owner to revoke a compromised commitment
 * without revealing personal identity, contacting the issuer, or exposing the main wallet secret.
 *
 * <p>At opt-in binding time, the user publishes {@code revocationHash = SHA-256("humanchain:revoke-hash:v1:" || revocationSecret)}.
 * To revoke later, the user reveals {@code revocationSecret}; the registry checks the hash in constant
 * time and marks the commitment as revoked.
 */
public class RevocationRegistry {

    private static final byte[] REVOKE_HASH_PREFIX =
            "humanchain:revoke-hash:v1:".getBytes(StandardCharsets.UTF_8);

    private final Map<String, String> revocationHashesByCommitment = new HashMap<>();
    private final Set<String> revokedCommitments = new HashSet<>();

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
        return java.util.HexFormat.of().formatHex(Hashing.sha256Bytes(input));
    }

    /**
     * Registers the public revocation hash bound to a commitment. Can be registered once per commitment.
     */
    public void bindRevocationHash(String commitment, String revocationHash) {
        if (commitment == null || commitment.isBlank()) {
            throw new IllegalArgumentException("commitment cannot be null or blank.");
        }
        if (revocationHash == null || revocationHash.isBlank()) {
            throw new IllegalArgumentException("revocationHash cannot be null or blank.");
        }
        if (revocationHashesByCommitment.containsKey(commitment)) {
            throw new IllegalStateException("Revocation hash is already bound for this commitment.");
        }
        revocationHashesByCommitment.put(commitment, revocationHash);
    }

    /**
     * Anonymously revokes a commitment by presenting its matching {@code revocationSecret}.
     * Returns {@code true} if the commitment was newly revoked, or {@code false} if no binding
     * exists, the proof is invalid, or it was already revoked.
     */
    public boolean revoke(String commitment, byte[] revocationSecret) {
        if (commitment == null || revocationSecret == null || revocationSecret.length == 0) {
            return false;
        }
        String expectedHash = revocationHashesByCommitment.get(commitment);
        if (expectedHash == null || revokedCommitments.contains(commitment)) {
            return false;
        }
        String providedHash = computeRevocationHash(revocationSecret);
        if (!Hashing.constantTimeEquals(expectedHash, providedHash)) {
            return false;
        }
        revokedCommitments.add(commitment);
        return true;
    }

    public boolean isRevoked(String commitment) {
        return commitment != null && revokedCommitments.contains(commitment);
    }

    public boolean hasBinding(String commitment) {
        return commitment != null && revocationHashesByCommitment.containsKey(commitment);
    }

    public int revokedCount() {
        return revokedCommitments.size();
    }

    public Set<String> getRevokedCommitments() {
        return Collections.unmodifiableSet(revokedCommitments);
    }
}
