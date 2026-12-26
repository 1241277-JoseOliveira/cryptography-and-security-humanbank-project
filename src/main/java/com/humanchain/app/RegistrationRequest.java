package com.humanchain.app;

import com.humanchain.chain.MerkleInclusionProof;

import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Public registration payload sent by a user wallet to an application.
 *
 * <p>Includes the identity public key, revocation hash, single-use registration nonce, and
 * ownership signature so the application can verify that the requester actually controls the
 * commitment being registered. Contains no raw secret, private key, or personal identity data.
 */
public record RegistrationRequest(
        String commitment,
        MerkleInclusionProof inclusionProof,
        String nullifier,
        PublicKey authPublicKey,
        PublicKey identityPublicKey,
        String revocationHash,
        byte[] registrationNonce,
        byte[] ownershipSignature) {

    public RegistrationRequest {
        Objects.requireNonNull(commitment, "commitment");
        Objects.requireNonNull(inclusionProof, "inclusionProof");
        Objects.requireNonNull(nullifier, "nullifier");
        Objects.requireNonNull(authPublicKey, "authPublicKey");
        Objects.requireNonNull(identityPublicKey, "identityPublicKey");
        Objects.requireNonNull(revocationHash, "revocationHash");
        Objects.requireNonNull(registrationNonce, "registrationNonce");
        Objects.requireNonNull(ownershipSignature, "ownershipSignature");
        registrationNonce = Arrays.copyOf(registrationNonce, registrationNonce.length);
        ownershipSignature = Arrays.copyOf(ownershipSignature, ownershipSignature.length);
    }

    @Override
    public byte[] registrationNonce() {
        return Arrays.copyOf(registrationNonce, registrationNonce.length);
    }

    @Override
    public byte[] ownershipSignature() {
        return Arrays.copyOf(ownershipSignature, ownershipSignature.length);
    }

    public String registrationNonceHex() {
        return HexFormat.of().formatHex(registrationNonce);
    }
}
