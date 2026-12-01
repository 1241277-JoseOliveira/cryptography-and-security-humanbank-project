package com.humanchain.util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public final class Hashing {
    private Hashing() {}

    /**
     * Computes the SHA-256 digest of a UTF-8 string and encodes it as lowercase hex.
     */
    public static String sha256Hex(String input) {
        return HexFormat.of().formatHex(sha256Bytes(input));
    }

    /**
     * Computes the raw 32-byte SHA-256 digest of a UTF-8 string.
     */
    public static byte[] sha256Bytes(String input) {
        return sha256Bytes(input.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Computes the raw 32-byte SHA-256 digest of the given bytes.
     */
    public static byte[] sha256Bytes(byte[] input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /**
     * Compares two strings in constant time to avoid timing side channels on hash checks.
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Compares two byte arrays in constant time using {@link MessageDigest#isEqual}.
     */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a, b);
    }
}