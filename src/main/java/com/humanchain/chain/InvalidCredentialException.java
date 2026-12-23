package com.humanchain.chain;

/**
 * Thrown when a commitment registration lacks a valid, matching, issuer-signed credential.
 */
public class InvalidCredentialException extends RuntimeException {
    public InvalidCredentialException(String message) {
        super(message);
    }
}
