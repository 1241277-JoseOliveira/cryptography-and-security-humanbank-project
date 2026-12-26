package com.humanchain.chain;

import com.humanchain.util.CommitmentFormat;
import com.humanchain.util.Hashing;

import java.security.PublicKey;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Authenticated anonymous revocation registry.
 *
 * <p>Because the revocation hash is embedded directly inside the v2 commitment
 * ({@code SHA-256("humanchain:commitment:v2:" || len(identityPubKey) || identityPubKey || revocationHash)}),
 * there is no separate unauthenticated binding step that an attacker could hijack. Only the holder
 * of the matching {@code revocationSecret} and {@code identityPublicKey} can revoke the commitment.
 */
public class RevocationRegistry {

    private final Set<String> revokedCommitments = new HashSet<>();

    /**
     * Anonymously revokes a commitment by proving that {@code identityPublicKey} and
     * {@code revocationSecret} recompute the exact target {@code commitment}.
     *
     * @return {@code true} if newly revoked; {@code false} if inputs are invalid, do not match
     *         {@code commitment}, or the commitment is already revoked.
     */
    public boolean revoke(String commitment, PublicKey identityPublicKey, byte[] revocationSecret) {
        if (commitment == null || commitment.isBlank()
                || !CommitmentFormat.isEd25519PublicKey(identityPublicKey)
                || revocationSecret == null || revocationSecret.length == 0) {
            return false;
        }
        if (revokedCommitments.contains(commitment)) {
            return false;
        }
        String revocationHash = CommitmentFormat.computeRevocationHash(revocationSecret);
        String expectedCommitment = CommitmentFormat.computeCommitment(identityPublicKey, revocationHash);
        if (!Hashing.constantTimeEquals(expectedCommitment, commitment)) {
            return false;
        }
        revokedCommitments.add(commitment);
        return true;
    }

    public boolean isRevoked(String commitment) {
        return commitment != null && revokedCommitments.contains(commitment);
    }

    public int revokedCount() {
        return revokedCommitments.size();
    }

    public Set<String> getRevokedCommitments() {
        return Collections.unmodifiableSet(revokedCommitments);
    }

    /** Restores a commitment from the local authenticated revocation store. */
    public void restoreRevokedCommitment(String commitment) {
        if (commitment == null || !commitment.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid persisted revocation commitment.");
        }
        revokedCommitments.add(commitment);
    }
}
