package com.humanchain.chain;

import com.humanchain.util.Hashing;

import java.util.List;
import java.util.Objects;

/**
 * Blockchain block carrying commitment entries together with their issuer signature(s),
 * commitment count, Merkle root of commitments, and Merkle root of issuer credentials.
 */
public class Block {

    private final int index;
    private final long timestamp;
    private final String previousHash;
    private final List<CommitmentEntry> entries;
    private final List<String> commitments;
    private final int commitmentCount;
    private final String merkleRoot;
    private final String credentialsRoot;

    private long nonce;
    private String hash;

    /**
     * Convenience constructor for raw commitment strings (no attached issuer credentials).
     * Chains configured with a trusted issuer policy reject entries lacking valid signatures.
     */
    public Block(int index, long timestamp, String previousHash, List<String> commitments) {
        this(
                index,
                timestamp,
                previousHash,
                Objects.requireNonNull(commitments, "commitments").stream()
                        .map(c -> new CommitmentEntry(c, List.of()))
                        .toList(),
                true);
    }

    /**
     * Creates a block from full {@link CommitmentEntry} records carrying issuer signature(s).
     */
    public static Block fromEntries(
            int index,
            long timestamp,
            String previousHash,
            List<CommitmentEntry> entries) {
        return new Block(index, timestamp, previousHash, entries, true);
    }

    /** Restores a persisted block with its original nonce; derived roots and hash are recomputed. */
    public static Block restore(int index, long timestamp, String previousHash,
                                List<CommitmentEntry> entries, long nonce) {
        Block block = new Block(index, timestamp, previousHash, entries, true);
        block.nonce = nonce;
        block.refreshHash();
        return block;
    }

    private Block(
            int index,
            long timestamp,
            String previousHash,
            List<CommitmentEntry> entries,
            boolean internal) {
        Objects.requireNonNull(previousHash, "previousHash");
        Objects.requireNonNull(entries, "entries");

        this.index = index;
        this.timestamp = timestamp;
        this.previousHash = previousHash;
        this.entries = List.copyOf(entries);
        this.commitments = this.entries.stream()
                .map(CommitmentEntry::commitment)
                .toList();
        this.commitmentCount = this.entries.size();
        this.merkleRoot = MerkleTree.computeRoot(this.commitments);
        this.credentialsRoot = computeCredentialsRoot(this.entries);
        this.nonce = 0;
        this.hash = computeHash();
    }

    /**
     * Computes the Merkle root binding every commitment to its attached issuer signature(s).
     */
    public static String computeCredentialsRoot(List<CommitmentEntry> entries) {
        Objects.requireNonNull(entries, "entries");
        List<String> leaves = entries.stream()
                .map(CommitmentEntry::canonicalLeaf)
                .toList();
        return MerkleTree.computeRoot(leaves);
    }

    public String computeHash() {
        String header = index + "|" + timestamp + "|" + previousHash + "|"
                + merkleRoot + "|" + credentialsRoot + "|" + commitmentCount + "|" + nonce;
        return Hashing.sha256Hex(header);
    }

    public void incrementNonce() {
        nonce++;
        refreshHash();
    }

    public void refreshHash() {
        this.hash = computeHash();
    }

    public int getIndex() {
        return index;
    }

    public long getTimestamp() {
        return timestamp;
    }

    public String getPreviousHash() {
        return previousHash;
    }

    public List<CommitmentEntry> getEntries() {
        return entries;
    }

    public List<String> getCommitments() {
        return commitments;
    }

    public int getCommitmentCount() {
        return commitmentCount;
    }

    public String getMerkleRoot() {
        return merkleRoot;
    }

    public String getCredentialsRoot() {
        return credentialsRoot;
    }

    public long getNonce() {
        return nonce;
    }

    public String getHash() {
        return hash;
    }

    @Override
    public String toString() {
        return "Block #" + index
                + " | hash=" + hash.substring(0, 10) + "..."
                + " | commitments=" + commitmentCount
                + " | nonce=" + nonce;
    }
}
