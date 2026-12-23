package com.humanchain.wallet;

/**
 * Thrown when saving, parsing, or decrypting an encrypted user wallet fails.
 */
public class WalletStorageException extends RuntimeException {
    public WalletStorageException(String message) {
        super(message);
    }

    public WalletStorageException(String message, Throwable cause) {
        super(message, cause);
    }
}
