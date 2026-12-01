package com.humanchain.chain;

import java.util.List;
import java.util.Objects;

/**
 * Self-contained inclusion proof binding a commitment to a block's Merkle root.
 */
public record MerkleInclusionProof(int blockIndex, String merkleRoot, List<MerkleStep> steps) {

    public MerkleInclusionProof {
        if (blockIndex < 0) {
            throw new IllegalArgumentException("blockIndex must be non-negative");
        }
        Objects.requireNonNull(merkleRoot, "merkleRoot");
        Objects.requireNonNull(steps, "steps");
        steps = List.copyOf(steps);
    }
}

