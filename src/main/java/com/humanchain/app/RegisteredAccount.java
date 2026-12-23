package com.humanchain.app;

import java.security.PublicKey;
import java.util.Objects;

/**
 * Represents a human account registered in a specific application (US-15).
 */
public record RegisteredAccount(
        String nullifier,
        String commitment,
        PublicKey authPublicKey,
        long registeredAtEpochMs) {

    public RegisteredAccount {
        Objects.requireNonNull(nullifier, "nullifier");
        Objects.requireNonNull(commitment, "commitment");
        Objects.requireNonNull(authPublicKey, "authPublicKey");
    }
}
