package com.humanchain.app;

import com.humanchain.chain.MerkleInclusionProof;

import java.security.PublicKey;
import java.util.Objects;

/**
 * Public registration payload sent by a user wallet to an application.
 * Contains no raw secret, private key, or personal identity data.
 */
public record RegistrationRequest(
        String commitment,
        MerkleInclusionProof inclusionProof,
        String nullifier,
        PublicKey authPublicKey) {

    public RegistrationRequest {
        Objects.requireNonNull(commitment, "commitment");
        Objects.requireNonNull(inclusionProof, "inclusionProof");
        Objects.requireNonNull(nullifier, "nullifier");
        Objects.requireNonNull(authPublicKey, "authPublicKey");
    }
}
