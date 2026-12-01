package com.humanchain.issuer;

/**
 * Thrown when a person attempts to obtain more than one credential for the same document.
 */
public class DuplicateCredentialException extends RuntimeException {
    public DuplicateCredentialException(String message) {
        super(message);
    }
}

