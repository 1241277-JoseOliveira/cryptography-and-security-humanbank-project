package com.humanchain.chain;

/**
 * Thrown when attempting to register a commitment that is already queued or recorded on-chain.
 */
public class DuplicateCommitmentException extends RuntimeException {
    public DuplicateCommitmentException(String message) {
        super(message);
    }
}
