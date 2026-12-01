package com.humanchain.chain;

import com.humanchain.util.Hashing;

import java.util.List;
import java.util.Objects;

public class Block {

    private final int index;
    private final long timestamp;
    private final String previousHash;
    private final List<String> commitments;
    private final String merkleRoot;

    private long nonce;
    private String hash;

    public Block(int index, long timestamp, String previousHash, List<String> commitments) {
        Objects.requireNonNull(previousHash, "previousHash");
        Objects.requireNonNull(commitments, "commitments");

        this.index = index;
        this.timestamp = timestamp;
        this.previousHash = previousHash;
        this.commitments = List.copyOf(commitments);
        this.merkleRoot = MerkleTree.computeRoot(this.commitments);
        this.nonce = 0;
        this.hash = computeHash();
    }

    public String computeHash() {
        String header = index + "|" + timestamp + "|" + previousHash + "|" + merkleRoot + "|" + nonce;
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

    public List<String> getCommitments() {
        return commitments;
    }

    public String getMerkleRoot() {
        return merkleRoot;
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
                + " | commitments=" + commitments.size()
                + " | nonce=" + nonce;
    }
}