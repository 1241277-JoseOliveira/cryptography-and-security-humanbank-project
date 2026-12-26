package com.humanchain.chain;

import com.humanchain.issuer.CredentialVerifier;
import com.humanchain.issuer.MultiIssuerRegistry;
import com.humanchain.issuer.RsaPublicKey;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.util.Hashing;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Append-only proof-of-personhood blockchain storing commitments together with their issuer
 * signatures, Merkle roots, commitment counts, and Proof-of-Work chaining.
 */
public class Blockchain {

    static final String GENESIS_PREVIOUS_HASH = "0".repeat(64);
    static final long GENESIS_TIMESTAMP = 0L;

    private final List<Block> chain = new ArrayList<>();
    private final List<CommitmentEntry> pending = new ArrayList<>();
    private final Set<String> registeredCommitments = new HashSet<>();
    private final int difficulty;
    private final RsaPublicKey trustedIssuerPublicKey;
    private final MultiIssuerRegistry multiIssuerRegistry;

    public Blockchain(int difficulty) {
        this(difficulty, null, null);
    }

    /**
     * Creates a blockchain that requires a valid signature from {@code trustedIssuerPublicKey}
     * for every registered commitment.
     */
    public Blockchain(int difficulty, RsaPublicKey trustedIssuerPublicKey) {
        this(difficulty, trustedIssuerPublicKey, null);
    }

    /**
     * Creates a blockchain that requires a strict-majority quorum from multiple independent
     * trusted issuers for every registered commitment.
     */
    public Blockchain(int difficulty, MultiIssuerRegistry multiIssuerRegistry) {
        this(difficulty, null, Objects.requireNonNull(multiIssuerRegistry, "multiIssuerRegistry"));
    }

    private Blockchain(int difficulty, RsaPublicKey trustedIssuerPublicKey, MultiIssuerRegistry multiIssuerRegistry) {
        if (difficulty < 0) {
            throw new IllegalArgumentException("The difficulty can't be negative.");
        }
        this.difficulty = difficulty;
        this.trustedIssuerPublicKey = trustedIssuerPublicKey;
        this.multiIssuerRegistry = multiIssuerRegistry;

        Block genesis = Block.fromEntries(0, GENESIS_TIMESTAMP, GENESIS_PREVIOUS_HASH, List.of());
        ProofOfWork.mine(genesis, difficulty);
        chain.add(genesis);
    }

    /** Recreates an audited chain from its complete persisted block snapshot without mining it again. */
    public static Blockchain restore(int difficulty, RsaPublicKey trustedIssuerPublicKey, List<Block> blocks) {
        Objects.requireNonNull(blocks, "blocks");
        if (trustedIssuerPublicKey == null) {
            throw new IllegalArgumentException("A trusted issuer key is required to restore the web registry.");
        }
        Blockchain restored = new Blockchain(difficulty, trustedIssuerPublicKey);
        restored.chain.clear();
        restored.registeredCommitments.clear();
        for (Block block : blocks) {
            restored.chain.add(Objects.requireNonNull(block, "block"));
            for (CommitmentEntry entry : block.getEntries()) {
                if (!restored.registeredCommitments.add(entry.commitment())) {
                    throw new IllegalArgumentException("Persisted chain contains a duplicate commitment.");
                }
            }
        }
        ValidationResult result = restored.validate();
        if (!result.valid()) {
            throw new IllegalArgumentException("Persisted chain is invalid at block "
                    + result.invalidBlockIndex() + ": " + result.reason());
        }
        return restored;
    }

    /** Returns an independent copy of the complete chain for isolated attack demonstrations. */
    public Blockchain copyForSimulation() {
        Blockchain copy = new Blockchain(difficulty, trustedIssuerPublicKey, multiIssuerRegistry);
        copy.chain.clear();
        copy.registeredCommitments.clear();
        for (Block block : chain) {
            Block blockCopy = Block.restore(block.getIndex(), block.getTimestamp(), block.getPreviousHash(),
                    block.getEntries(), block.getNonce());
            copy.chain.add(blockCopy);
            blockCopy.getEntries().forEach(entry -> copy.registeredCommitments.add(entry.commitment()));
        }
        copy.pending.addAll(pending);
        return copy;
    }

    /**
     * Low-level helper for standalone blockchain exploration and unit tests.
     * When a trusted issuer or multi-issuer quorum is configured, callers must use
     * {@link #registerCommitment(String, SignedCredential)} or
     * {@link #registerCommitmentWithQuorum(String, List)} instead.
     */
    public void addCommitment(String commitment) {
        if (trustedIssuerPublicKey != null || multiIssuerRegistry != null) {
            throw new IllegalStateException(
                    "Trusted issuer policy is configured; use registerCommitment(...) with valid credentials.");
        }
        if (commitment == null || commitment.isBlank()) {
            throw new IllegalArgumentException("Commitment cannot be null or blank.");
        }
        if (!registeredCommitments.add(commitment)) {
            throw new DuplicateCommitmentException("Commitment is already registered: " + commitment);
        }
        pending.add(new CommitmentEntry(commitment, List.of()));
    }

    /**
     * Registers a commitment accompanied by a valid blind-signed credential issued for that exact
     * commitment by the configured trusted issuer. Rejects invalid signatures, mismatched
     * payloads, credentials from untrusted issuers, and duplicate commitments (pending or mined).
     */
    public void registerCommitment(String commitment, SignedCredential credential) {
        if (multiIssuerRegistry != null) {
            throw new IllegalStateException(
                    "Multi-issuer quorum is configured; use registerCommitmentWithQuorum(commitment, credentials).");
        }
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
        pending.add(new CommitmentEntry(commitment, List.of(credential)));
    }

    /**
     * Registers a commitment approved by a strict-majority quorum of distinct independent issuers.
     */
    public void registerCommitmentWithQuorum(String commitment, List<SignedCredential> credentials) {
        if (multiIssuerRegistry == null) {
            throw new IllegalStateException(
                    "No multi-issuer registry configured on this blockchain.");
        }
        if (commitment == null || commitment.isBlank()) {
            throw new InvalidCredentialException("Commitment cannot be null or blank.");
        }
        if (!multiIssuerRegistry.verifyQuorum(commitment, credentials)) {
            throw new InvalidCredentialException(
                    "Commitment does not meet the required multi-issuer quorum ("
                            + multiIssuerRegistry.getRequiredApprovals() + "-of-"
                            + multiIssuerRegistry.getTotalIssuers() + ").");
        }
        if (!registeredCommitments.add(commitment)) {
            throw new DuplicateCommitmentException(
                    "Commitment is already registered on the blockchain.");
        }
        pending.add(new CommitmentEntry(commitment, credentials));
    }

    public boolean containsCommitment(String commitment) {
        return commitment != null && registeredCommitments.contains(commitment);
    }

    public Optional<RsaPublicKey> getTrustedIssuerPublicKey() {
        return Optional.ofNullable(trustedIssuerPublicKey);
    }

    public Optional<MultiIssuerRegistry> getMultiIssuerRegistry() {
        return Optional.ofNullable(multiIssuerRegistry);
    }

    public Block mineBlock() {
        if (pending.isEmpty()) {
            throw new IllegalStateException("No pending commitments.");
        }
        Block previous = chain.get(chain.size() - 1);
        Block block = Block.fromEntries(previous.getIndex() + 1, System.currentTimeMillis(),
                previous.getHash(), pending);
        ProofOfWork.mine(block, difficulty);
        chain.add(block);
        pending.clear();
        return block;
    }

    /**
     * Performs a complete independent audit of the chain:
     * block linkage, header hash, commitment count, commitment Merkle root, credentials Merkle root,
     * Proof of Work, cross-chain duplicate rejection, and issuer signature verification.
     */
    public ValidationResult validate() {
        Set<String> seenCommitments = new HashSet<>();

        for (int i = 0; i < chain.size(); i++) {
            Block block = chain.get(i);

            if (block.getIndex() != i) {
                return ValidationResult.invalid(i, "Expected index: expected " + i
                        + ", found " + block.getIndex());
            }

            if (i == 0) {
                if (!block.getPreviousHash().equals(GENESIS_PREVIOUS_HASH)
                        || block.getTimestamp() != GENESIS_TIMESTAMP
                        || !block.getEntries().isEmpty()
                        || block.getCommitmentCount() != 0) {
                    return ValidationResult.invalid(i, "The genesis block was modified");
                }
            } else if (!block.getPreviousHash().equals(chain.get(i - 1).getHash())) {
                return ValidationResult.invalid(i,
                        "previousHash does not match the hash of the previous block");
            }

            if (block.getCommitmentCount() != block.getEntries().size()) {
                return ValidationResult.invalid(i,
                        "The stored commitmentCount does not match the entries in the block");
            }

            if (!block.getHash().equals(block.computeHash())) {
                return ValidationResult.invalid(i,
                        "The stored hash does not match the block content");
            }

            if (!block.getMerkleRoot().equals(MerkleTree.computeRoot(block.getCommitments()))) {
                return ValidationResult.invalid(i,
                        "The Merkle root does not match the commitments");
            }

            if (!block.getCredentialsRoot().equals(Block.computeCredentialsRoot(block.getEntries()))) {
                return ValidationResult.invalid(i,
                        "The credentials Merkle root does not match the attached issuer signatures");
            }

            if (!ProofOfWork.meetsDifficulty(block.getHash(), difficulty)) {
                return ValidationResult.invalid(i,
                        "The hash does not meet the difficulty (Proof of Work)");
            }

            for (CommitmentEntry entry : block.getEntries()) {
                if (!seenCommitments.add(entry.commitment())) {
                    return ValidationResult.invalid(i,
                            "Duplicate commitment detected on the blockchain");
                }

                if (trustedIssuerPublicKey != null) {
                    if (entry.issuerCredentials().isEmpty()) {
                        return ValidationResult.invalid(i,
                                "Commitment is missing the required issuer signature");
                    }
                    boolean hasValidSignature = entry.issuerCredentials().stream()
                            .anyMatch(cred -> Hashing.constantTimeEquals(entry.commitment(), cred.payload())
                                    && CredentialVerifier.verify(cred, trustedIssuerPublicKey));
                    if (!hasValidSignature) {
                        return ValidationResult.invalid(i,
                                "Commitment carries an invalid or untrusted issuer signature");
                    }
                } else if (multiIssuerRegistry != null) {
                    if (!multiIssuerRegistry.verifyQuorum(entry.commitment(), entry.issuerCredentials())) {
                        return ValidationResult.invalid(i,
                                "Commitment lacks valid signatures from the required issuer quorum");
                    }
                }
            }
        }
        return ValidationResult.ok();
    }

    public int height() {
        return chain.size();
    }

    public int totalCommitments() {
        return chain.stream().mapToInt(Block::getCommitmentCount).sum();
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
        if (commitment == null || proof == null || proof.blockIndex() < 0 || proof.blockIndex() >= chain.size()) {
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
