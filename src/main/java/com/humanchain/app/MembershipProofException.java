package com.humanchain.app;

/**
 * Thrown when a user cannot prove membership of their commitment in the published blockchain
 * Merkle root (US-17).
 */
public class MembershipProofException extends RuntimeException {
    public MembershipProofException(String message) {
        super(message);
    }
}
