package com.humanchain.chain;

import com.humanchain.issuer.CredentialVerifier;
import com.humanchain.issuer.RsaPublicKey;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.util.Hashing;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

public class Blockchain {

    static final String GENESIS_PREVIOUS_HASH = "0".repeat(64);
    static final long GENESIS_TIMESTAMP = 0L;

    private final List<Block> chain = new ArrayList<>();
    private final List<String> pending = new ArrayList<>();
    private final Set<String> registeredCommitments = new HashSet<>();
    private final int difficulty;
    private final RsaPublicKey trustedIssuerPublicKey;

    public Blockchain(int difficulty) {
        this(difficulty, null);
    }

    /**
     * Creates a blockchain that requires a valid signature from {@code trustedIssuerPublicKey}
     * for every registered commitment (US-12).
     */
    public Blockchain(int difficulty, RsaPublicKey trustedIssuerPublicKey) {
        if (difficulty < 0) {
            throw new IllegalArgumentException("The difficulty can't be negative.");
        }
        this.difficulty = difficulty;
        this.trustedIssuerPublicKey = trustedIssuerPublicKey;

        Block genesis = new Block(0, GENESIS_TIMESTAMP, GENESIS_PREVIOUS_HASH, List.of());
        ProofOfWork.mine(genesis, difficulty);
        chain.add(genesis);
    }

    /**
     * Low-level helper used by Epic A tests and standalone blockchain explorer mode.
     * When a trusted issuer public key is configured, callers must use
     * {@link #registerCommitment(String, SignedCredential)} instead.
     */
    public void addCommitment(String commitment) {
        if (trustedIssuerPublicKey != null) {
            throw new IllegalStateException(
                    "Trusted issuer is configured; use registerCommitment(commitment, credential).");
        }
        if (commitment == null || commitment.isBlank()) {
            throw new IllegalArgumentException("Commitment cannot be null or blank.");
        }
        if (!registeredCommitments.add(commitment)) {
            throw new DuplicateCommitmentException("Commitment is already registered: " + commitment);
        }
        pending.add(commitment);
    }

    /**
     * Registers a commitment accompanied by a valid blind-signed credential issued for that exact
     * commitment by the configured trusted issuer (US-12). Rejects invalid signatures, mismatched
     * payloads, credentials from untrusted issuers, and duplicate commitments (pending or mined).
     */
    public void registerCommitment(String commitment, SignedCredential credential) {
        if (trustedIssuerPublicKey == null) {
            throw new IllegalStateException(
                    "No trusted issuer public key configured on this blockchain.");
        }
        if (commitment == null || commitment.isBlank()) {
            throw new InvalidCredentialException("Commitment cannot be null or blank.");
        }
        if (credential == null) {
            throw new InvalidCredentialException(
                    "A signed credential is required to register a commitment.");
        }
        if (!Hashing.constantTimeEquals(commitment, credential.payload())) {
            throw new InvalidCredentialException(
                    "Credential payload does not match the submitted commitment.");
        }
        if (!CredentialVerifier.verify(credential, trustedIssuerPublicKey)) {
            throw new InvalidCredentialException(
                    "Credential signature is invalid or from an untrusted issuer.");
        }
        if (!registeredCommitments.add(commitment)) {
            throw new DuplicateCommitmentException(
                    "Commitment is already registered on the blockchain.");
        }
        pending.add(commitment);
    }

    public boolean containsCommitment(String commitment) {
        return commitment != null && registeredCommitments.contains(commitment);
    }

    public Optional<RsaPublicKey> getTrustedIssuerPublicKey() {
        return Optional.ofNullable(trustedIssuerPublicKey);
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

    public List<Block> getBlocks() {
        return List.copyOf(chain);
    }

    public int pendingCount() {
        return pending.size();
    }

    /**
     * Generates a logarithmic Merkle inclusion proof for a committed entry without exposing siblings' raw data.
     */
    public Optional<MerkleInclusionProof> generateInclusionProof(String commitment) {
        Objects.requireNonNull(commitment, "commitment");
        for (Block block : chain) {
            int idx = block.getCommitments().indexOf(commitment);
            if (idx >= 0) {
                List<MerkleStep> steps = MerkleTree.generateProof(block.getCommitments(), idx);
                return Optional.of(new MerkleInclusionProof(block.getIndex(), block.getMerkleRoot(), steps));
            }
        }
        return Optional.empty();
    }

    /**
     * Verifies an inclusion proof against the published Merkle root of the referenced block in this chain.
     */
    public boolean verifyInclusionProof(String commitment, MerkleInclusionProof proof) {
        if (commitment == null || proof == null || proof.blockIndex() >= chain.size()) {
            return false;
        }
        Block block = chain.get(proof.blockIndex());
        if (!block.getMerkleRoot().equals(proof.merkleRoot())) {
            return false;
        }
        return MerkleTree.verifyProof(commitment, proof.steps(), proof.merkleRoot());
    }

    List<Block> blocksForTesting() {
        return chain;
    }
}