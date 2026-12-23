package com.humanchain.app;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Signed response proving possession of the account's Ed25519 private key for a challenge nonce (US-16).
 */
public record AuthResponse(
        String appId,
        String nullifier,
        byte[] nonce,
        byte[] signature) {

    public AuthResponse {
        Objects.requireNonNull(appId, "appId");
        Objects.requireNonNull(nullifier, "nullifier");
        Objects.requireNonNull(nonce, "nonce");
        Objects.requireNonNull(signature, "signature");
        nonce = Arrays.copyOf(nonce, nonce.length);
        signature = Arrays.copyOf(signature, signature.length);
    }

    @Override
    public byte[] nonce() {
        return Arrays.copyOf(nonce, nonce.length);
    }

    @Override
    public byte[] signature() {
        return Arrays.copyOf(signature, signature.length);
    }

    public String nonceHex() {
        return HexFormat.of().formatHex(nonce);
    }
}
