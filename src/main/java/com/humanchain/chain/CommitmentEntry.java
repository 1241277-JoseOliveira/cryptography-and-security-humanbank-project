package com.humanchain.chain;

import com.humanchain.issuer.SignedCredential;
import com.humanchain.util.Hashing;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * On-chain record binding a public human commitment to the issuer signature(s) that authorized it.
 * Storing issuer credentials directly in blocks enables full independent auditing of the chain.
 */
public record CommitmentEntry(String commitment, List<SignedCredential> issuerCredentials) {

    public CommitmentEntry {
        if (commitment == null || commitment.isBlank()) {
            throw new IllegalArgumentException("commitment cannot be null or blank.");
        }
        Objects.requireNonNull(issuerCredentials, "issuerCredentials");
        issuerCredentials = List.copyOf(issuerCredentials);
        for (SignedCredential credential : issuerCredentials) {
            if (credential == null) {
                throw new IllegalArgumentException("issuerCredentials cannot contain null entries.");
            }
            if (!Hashing.constantTimeEquals(commitment, credential.payload())) {
                throw new IllegalArgumentException(
                        "Issuer credential payload does not match the entry commitment.");
            }
        }
    }

    /**
     * Canonical string representation used when computing the block's credentials Merkle root.
     */
    public String canonicalLeaf() {
        String sigs = issuerCredentials.stream()
                .map(SignedCredential::signatureHex)
                .collect(Collectors.joining(","));
        return commitment + "|" + sigs;
    }
}
