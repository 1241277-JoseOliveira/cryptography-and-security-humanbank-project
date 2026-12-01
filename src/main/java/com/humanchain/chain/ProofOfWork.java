package com.humanchain.chain;

public final class ProofOfWork {

    private ProofOfWork() {}

    public static boolean meetsDifficulty(String hash, int difficulty) {
        return hash.startsWith("0".repeat(difficulty));
    }

    public static void mine(Block block, int difficulty) {
        while (!meetsDifficulty(block.getHash(), difficulty)) {
            block.incrementNonce();
        }
    }
}