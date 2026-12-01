package com.humanchain.chain;

import java.util.ArrayList;
import java.util.List;

/**
 * Hashcash-style Proof of Work requiring a configurable number of leading hex zeros.
 */
public final class ProofOfWork {

    public record MiningBenchmarkResult(int difficulty, int samples, double averageMillis, double averageNonces) {}

    private ProofOfWork() {}

    public static boolean meetsDifficulty(String hash, int difficulty) {
        if (difficulty < 0) {
            throw new IllegalArgumentException("The difficulty can't be negative.");
        }
        return hash.startsWith("0".repeat(difficulty));
    }

    public static void mine(Block block, int difficulty) {
        if (difficulty < 0) {
            throw new IllegalArgumentException("The difficulty can't be negative.");
        }
        while (!meetsDifficulty(block.getHash(), difficulty)) {
            block.incrementNonce();
        }
    }

    /**
     * Measures average mining time and nonce attempts across difficulties {@code minDifficulty..maxDifficulty}.
     */
    public static List<MiningBenchmarkResult> benchmark(int minDifficulty, int maxDifficulty, int samplesPerDifficulty) {
        if (minDifficulty < 0 || maxDifficulty < minDifficulty) {
            throw new IllegalArgumentException("Invalid difficulty range.");
        }
        if (samplesPerDifficulty <= 0) {
            throw new IllegalArgumentException("samplesPerDifficulty must be positive.");
        }

        List<MiningBenchmarkResult> results = new ArrayList<>();
        String dummyPrev = "0".repeat(64);
        for (int diff = minDifficulty; diff <= maxDifficulty; diff++) {
            long totalNanos = 0;
            long totalNonces = 0;
            for (int s = 0; s < samplesPerDifficulty; s++) {
                Block sampleBlock = new Block(1, s + 1L, dummyPrev, List.of("benchmark-" + diff + "-" + s));
                long start = System.nanoTime();
                mine(sampleBlock, diff);
                long elapsed = System.nanoTime() - start;
                totalNanos += elapsed;
                totalNonces += sampleBlock.getNonce();
            }
            double avgMillis = (totalNanos / 1_000_000.0) / samplesPerDifficulty;
            double avgNonces = (double) totalNonces / samplesPerDifficulty;
            results.add(new MiningBenchmarkResult(diff, samplesPerDifficulty, avgMillis, avgNonces));
        }
        return results;
    }
}
