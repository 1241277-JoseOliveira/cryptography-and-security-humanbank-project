package com.humanchain.chain;

public record ValidationResult(boolean valid, int invalidBlockIndex, String reason) {

    public static ValidationResult ok() {
        return new ValidationResult(true, -1, "Valid Chain");
    }

    public static ValidationResult invalid(int blockIndex, String reason) {
        return new ValidationResult(false, blockIndex, reason);
    }
}