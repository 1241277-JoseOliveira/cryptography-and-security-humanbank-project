package com.humanchain.chain;

import com.humanchain.util.Hashing;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Utility for building SHA-256 Merkle trees and generating/verifying logarithmic inclusion proofs.
 */
public final class MerkleTree {

    private MerkleTree() {}

    /**
     * Computes the Merkle root for the given list of leaf payloads.
     */
    public static String computeRoot(List<String> leaves) {
        Objects.requireNonNull(leaves, "leaves");
        if (leaves.isEmpty()) {
            return Hashing.sha256Hex("empty");
        }

        List<String> level = hashLeaves(leaves);
        while (level.size() > 1) {
            level = nextLevel(level);
        }
        return level.get(0);
    }

    /**
     * Generates a Merkle inclusion proof for the first occurrence of {@code targetLeaf}.
     */
    public static List<MerkleStep> generateProof(List<String> leaves, String targetLeaf) {
        Objects.requireNonNull(leaves, "leaves");
        Objects.requireNonNull(targetLeaf, "targetLeaf");
        int index = leaves.indexOf(targetLeaf);
        if (index < 0) {
            throw new IllegalArgumentException("Target leaf is not present in the block.");
        }
        return generateProof(leaves, index);
    }

    /**
     * Generates a Merkle inclusion proof of size O(log N) for the leaf at {@code targetIndex}.
     */
    public static List<MerkleStep> generateProof(List<String> leaves, int targetIndex) {
        Objects.requireNonNull(leaves, "leaves");
        if (targetIndex < 0 || targetIndex >= leaves.size()) {
            throw new IndexOutOfBoundsException("Invalid leaf index: " + targetIndex);
        }

        List<MerkleStep> proof = new ArrayList<>();
        List<String> level = hashLeaves(leaves);
        int index = targetIndex;

        while (level.size() > 1) {
            if (index % 2 == 0) {
                String sibling = (index + 1 < level.size()) ? level.get(index + 1) : level.get(index);
                proof.add(new MerkleStep(sibling, MerkleStep.Direction.RIGHT));
            } else {
                String sibling = level.get(index - 1);
                proof.add(new MerkleStep(sibling, MerkleStep.Direction.LEFT));
            }
            level = nextLevel(level);
            index /= 2;
        }
        return List.copyOf(proof);
    }

    /**
     * Verifies a Merkle inclusion proof using only the leaf payload, the proof steps, and the expected root.
     */
    public static boolean verifyProof(String leaf, List<MerkleStep> proof, String expectedRoot) {
        if (leaf == null || proof == null || expectedRoot == null) {
            return false;
        }
        String current = hashLeaf(leaf);
        for (MerkleStep step : proof) {
            if (step.siblingDirection() == MerkleStep.Direction.LEFT) {
                current = hashNode(step.siblingHash(), current);
            } else {
                current = hashNode(current, step.siblingHash());
            }
        }
        return Hashing.constantTimeEquals(current, expectedRoot);
    }

    private static List<String> hashLeaves(List<String> leaves) {
        List<String> hashed = new ArrayList<>(leaves.size());
        for (String leaf : leaves) {
            hashed.add(hashLeaf(leaf));
        }
        return hashed;
    }

    private static List<String> nextLevel(List<String> level) {
        List<String> next = new ArrayList<>((level.size() + 1) / 2);
        for (int i = 0; i < level.size(); i += 2) {
            String left = level.get(i);
            String right = (i + 1 < level.size()) ? level.get(i + 1) : left;
            next.add(hashNode(left, right));
        }
        return next;
    }

    private static String hashLeaf(String leaf) {
        return Hashing.sha256Hex("leaf:" + leaf);
    }

    private static String hashNode(String left, String right) {
        return Hashing.sha256Hex("node:" + left + right);
    }
}
