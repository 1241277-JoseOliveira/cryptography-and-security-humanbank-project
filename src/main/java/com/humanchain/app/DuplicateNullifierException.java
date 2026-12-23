package com.humanchain.app;

/**
 * Thrown when an application registration reuses a nullifier (or commitment) that already
 * holds an account in the same application (US-15).
 */
public class DuplicateNullifierException extends RuntimeException {
    public DuplicateNullifierException(String message) {
        super(message);
    }
}
