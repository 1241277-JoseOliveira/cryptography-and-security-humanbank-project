package com.humanchain.app;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Single-use random registration challenge (nonce) issued by an application so the user wallet
 * can prove ownership of its identity key and commitment before an account is created.
 */
public record RegistrationChallenge(
        String appId,
        byte[] nonce,
        long expiresAtEpochMs) {

    public RegistrationChallenge {
        Objects.requireNonNull(appId, "appId");
        Objects.requireNonNull(nonce, "nonce");
        if (appId.isBlank()) {
            throw new IllegalArgumentException("appId cannot be blank.");
        }
        if (nonce.length == 0) {
            throw new IllegalArgumentException("nonce cannot be empty.");
        }
        nonce = Arrays.copyOf(nonce, nonce.length);
    }

    @Override
    public byte[] nonce() {
        return Arrays.copyOf(nonce, nonce.length);
    }

    public String nonceHex() {
        return HexFormat.of().formatHex(nonce);
    }
}
