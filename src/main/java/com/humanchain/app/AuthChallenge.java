package com.humanchain.app;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Single-use random authentication challenge (nonce) issued by an application (US-16).
 */
public record AuthChallenge(
        String appId,
        String nullifier,
        byte[] nonce,
        long expiresAtEpochMs) {

    private static final byte[] AUTH_DOMAIN_PREFIX =
            "humanchain:auth:v1".getBytes(StandardCharsets.UTF_8);

    public AuthChallenge {
        Objects.requireNonNull(appId, "appId");
        Objects.requireNonNull(nullifier, "nullifier");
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

    /**
     * Length-prefixed canonical byte representation signed by the wallet and verified by the app.
     */
    public static byte[] canonicalBytes(String appId, String nullifier, byte[] nonce) {
        Objects.requireNonNull(appId, "appId");
        Objects.requireNonNull(nullifier, "nullifier");
        Objects.requireNonNull(nonce, "nonce");
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            writeBytes(dos, AUTH_DOMAIN_PREFIX);
            writeBytes(dos, appId.getBytes(StandardCharsets.UTF_8));
            writeBytes(dos, nullifier.getBytes(StandardCharsets.UTF_8));
            writeBytes(dos, nonce);
            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to serialize canonical challenge bytes.", e);
        }
    }

    private static void writeBytes(DataOutputStream dos, byte[] data) throws IOException {
        dos.writeInt(data.length);
        dos.write(data);
    }
}
