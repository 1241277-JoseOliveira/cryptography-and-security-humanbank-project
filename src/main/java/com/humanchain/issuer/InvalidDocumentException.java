package com.humanchain.issuer;

/**
 * Thrown when a simulated document is missing, mismatched, or expired.
 */
public class InvalidDocumentException extends RuntimeException {
    public InvalidDocumentException(String message) {
        super(message);
    }
}

