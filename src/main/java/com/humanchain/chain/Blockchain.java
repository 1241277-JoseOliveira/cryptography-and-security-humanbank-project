package com.humanchain.chain;

import java.util.ArrayList;
import java.util.List;

public class Blockchain {

    static final String GENESIS_PREVIOUS_HASH = "0".repeat(64);
    static final long GENESIS_TIMESTAMP = 0L;

    private final List<Block> chain = new ArrayList<>();
    private final List<String> pending = new ArrayList<>();
    private final int difficulty;

    public Blockchain(int difficulty) {
        if (difficulty < 0) {
            throw new IllegalArgumentException("The difficulty can't be negative.");
        }
        this.difficulty = difficulty;

        Block genesis = new Block(0, GENESIS_TIMESTAMP, GENESIS_PREVIOUS_HASH, List.of());
        ProofOfWork.mine(genesis, difficulty);
        chain.add(genesis);
    }

    public void addCommitment(String commitment) {
        pending.add(commitment);
    }

    public Block mineBlock() {
        if (pending.isEmpty()) {
            throw new IllegalStateException("No pending commitments.");
        }
        Block previous = chain.get(chain.size() - 1);
        Block block = new Block(previous.getIndex() + 1, System.currentTimeMillis(),
                previous.getHash(), pending);
        ProofOfWork.mine(block, difficulty);
        chain.add(block);
        pending.clear();
        return block;
    }

    public ValidationResult validate() {
        for (int i = 0; i < chain.size(); i++) {
            Block block = chain.get(i);

            if (block.getIndex() != i) {
                return ValidationResult.invalid(i, "Expected index: expected " + i
                        + ", found " + block.getIndex());
            }

            if (i == 0) {
                if (!block.getPreviousHash().equals(GENESIS_PREVIOUS_HASH)
                        || block.getTimestamp() != GENESIS_TIMESTAMP
                        || !block.getCommitments().isEmpty()) {
                    return ValidationResult.invalid(i, "The genesis block was modified");
                }
            } else if (!block.getPreviousHash().equals(chain.get(i - 1).getHash())) {
                return ValidationResult.invalid(i,
                        "previousHash does not match the hash of the previous block");
            }

            if (!block.getHash().equals(block.computeHash())) {
                return ValidationResult.invalid(i,
                        "The stored hash does not match the block content");
            }

            if (!block.getMerkleRoot().equals(MerkleTree.computeRoot(block.getCommitments()))) {
                return ValidationResult.invalid(i,
                        "The Merkle root does not match the commitments");
            }

            if (!ProofOfWork.meetsDifficulty(block.getHash(), difficulty)) {
                return ValidationResult.invalid(i, "The hash does not meet the difficulty (Proof of Work)");
            }
        }
        return ValidationResult.ok();
    }

    public int height() {
        return chain.size();
    }

    public int totalCommitments() {
        return chain.stream().mapToInt(b -> b.getCommitments().size()).sum();
    }

    public Block getBlock(int index) {
        return chain.get(index);
    }

    public int getDifficulty() {
        return difficulty;
    }

    List<Block> blocksForTesting() {
        return chain;
    }
}