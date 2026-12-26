package com.humanchain.metrics;

import com.humanchain.chain.Block;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.MerkleInclusionProof;
import com.humanchain.chain.MerkleStep;
import com.humanchain.chain.MerkleTree;
import com.humanchain.wallet.UserWallet;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Performance metrics benchmark across population scales:
 * registration/mining time, serialized block size, Merkle proof size, and verification cost.
 */
public final class PerformanceMetrics {

    public static final List<Integer> DEFAULT_SCALES = List.of(10, 100, 1_000, 10_000);
    public static final int DEFAULT_DIFFICULTY = 1;
    private static final int VERIFICATION_SAMPLES = 50;

    public record ScaleMetric(
            int humanCount,
            int difficulty,
            double registrationTotalMs,
            double registrationAvgUsPerHuman,
            long blockSizeBytes,
            int merkleProofSteps,
            long merkleProofBytes,
            double merkleVerifyAvgUs) {

        public String formatRow() {
            return String.format(Locale.ROOT,
                    "| %6d | %11.2f | %13.2f | %11d | %11d | %11d | %12.2f |",
                    humanCount,
                    registrationTotalMs,
                    registrationAvgUsPerHuman,
                    blockSizeBytes,
                    merkleProofSteps,
                    merkleProofBytes,
                    merkleVerifyAvgUs);
        }
    }

    private PerformanceMetrics() {}

    public static List<ScaleMetric> measureDefaults() {
        return measure(DEFAULT_SCALES, DEFAULT_DIFFICULTY);
    }

    public static List<ScaleMetric> measure(List<Integer> scales, int difficulty) {
        Objects.requireNonNull(scales, "scales");
        if (difficulty < 0) {
            throw new IllegalArgumentException("difficulty cannot be negative.");
        }
        List<ScaleMetric> results = new ArrayList<>();
        for (int count : scales) {
            if (count <= 0) {
                throw new IllegalArgumentException("Scale count must be positive: " + count);
            }
            results.add(measureSingle(count, difficulty));
        }
        return results;
    }

    public static ScaleMetric measureSingle(int humanCount, int difficulty) {
        if (humanCount <= 0) {
            throw new IllegalArgumentException("humanCount must be positive.");
        }
        if (difficulty < 0) {
            throw new IllegalArgumentException("difficulty cannot be negative.");
        }

        Blockchain chain = new Blockchain(difficulty);
        List<String> commitments = new ArrayList<>(humanCount);

        long regStartNs = System.nanoTime();
        for (int i = 0; i < humanCount; i++) {
            String commitment = UserWallet.generate().getCommitment();
            commitments.add(commitment);
            chain.addCommitment(commitment);
        }
        Block minedBlock = chain.mineBlock();
        long regEndNs = System.nanoTime();

        double regTotalMs = (regEndNs - regStartNs) / 1_000_000.0;
        double regAvgUs = (regEndNs - regStartNs) / (1_000.0 * humanCount);

        long blockSizeBytes = estimateBlockSizeBytes(minedBlock);

        // Pre-generate proofs for sampled indices, then measure pure verification cost
        int sampleCount = Math.min(VERIFICATION_SAMPLES, humanCount);
        List<String> sampleCommitments = new ArrayList<>(sampleCount);
        List<MerkleInclusionProof> sampleProofs = new ArrayList<>(sampleCount);
        for (int i = 0; i < sampleCount; i++) {
            int idx = (int) ((long) i * humanCount / sampleCount);
            String c = commitments.get(idx);
            List<MerkleStep> steps = MerkleTree.generateProof(minedBlock.getCommitments(), idx);
            sampleCommitments.add(c);
            sampleProofs.add(new MerkleInclusionProof(minedBlock.getIndex(), minedBlock.getMerkleRoot(), steps));
        }

        MerkleInclusionProof firstProof = sampleProofs.get(0);
        int proofSteps = firstProof.steps().size();
        long proofBytes = estimateProofSizeBytes(firstProof);

        long verifyStartNs = System.nanoTime();
        for (int i = 0; i < sampleCount; i++) {
            boolean ok = chain.verifyInclusionProof(sampleCommitments.get(i), sampleProofs.get(i));
            if (!ok) {
                throw new IllegalStateException("Unexpected Merkle verification failure during benchmark.");
            }
        }
        long verifyEndNs = System.nanoTime();
        double verifyAvgUs = (verifyEndNs - verifyStartNs) / (1_000.0 * sampleCount);

        return new ScaleMetric(
                humanCount,
                difficulty,
                regTotalMs,
                regAvgUs,
                blockSizeBytes,
                proofSteps,
                proofBytes,
                verifyAvgUs);
    }

    public static String formatMarkdownTable(List<ScaleMetric> metrics) {
        StringBuilder sb = new StringBuilder();
        sb.append("| Humans | Registo (ms) | Registo (µs/h) | Bloco (B) | Proof Steps | Proof (B) | Verify (µs) |\n");
        sb.append("|-------:|------------:|--------------:|----------:|------------:|----------:|------------:|\n");
        for (ScaleMetric m : metrics) {
            sb.append(m.formatRow()).append('\n');
        }
        return sb.toString();
    }

    static long estimateBlockSizeBytes(Block block) {
        StringBuilder sb = new StringBuilder();
        sb.append(block.getIndex()).append('|')
                .append(block.getTimestamp()).append('|')
                .append(block.getPreviousHash()).append('|')
                .append(block.getMerkleRoot()).append('|')
                .append(block.getNonce()).append('|')
                .append(block.getHash()).append('\n');
        for (String c : block.getCommitments()) {
            sb.append(c).append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8).length;
    }

    static long estimateProofSizeBytes(MerkleInclusionProof proof) {
        StringBuilder sb = new StringBuilder();
        sb.append(proof.blockIndex()).append('|')
                .append(proof.merkleRoot()).append('\n');
        for (MerkleStep step : proof.steps()) {
            sb.append(step.siblingDirection()).append(':').append(step.siblingHash()).append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8).length;
    }

    public static void main(String[] args) {
        int difficulty = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_DIFFICULTY;
        List<ScaleMetric> metrics = measure(DEFAULT_SCALES, difficulty);
        System.out.println("HumanChain Scalability Metrics (PoW difficulty=" + difficulty + ")");
        System.out.print(formatMarkdownTable(metrics));
    }
}
