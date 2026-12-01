package com.humanchain.chain;

import java.util.Objects;

/**
 * Represents a single sibling step along a Merkle inclusion proof path.
 *
 * @param siblingHash      hex-encoded hash of the sibling node at this tree level
 * @param siblingDirection whether the sibling is concatenated on the LEFT or RIGHT
 */
public record MerkleStep(String siblingHash, Direction siblingDirection) {

    public enum Direction {
        LEFT,
        RIGHT
    }

    public MerkleStep {
        Objects.requireNonNull(siblingHash, "siblingHash");
        Objects.requireNonNull(siblingDirection, "siblingDirection");
    }
}
