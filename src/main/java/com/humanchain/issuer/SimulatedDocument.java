package com.humanchain.issuer;

import java.time.LocalDate;
import java.util.Objects;

/**
 * Simulated fictional identity document (e.g. fictional Citizen Card) used solely for local testing.
 * No real personal data is used anywhere in HumanChain.
 */
public record SimulatedDocument(String fullName, String documentNumber, LocalDate expiryDate) {

    public SimulatedDocument {
        Objects.requireNonNull(fullName, "fullName");
        Objects.requireNonNull(documentNumber, "documentNumber");
        Objects.requireNonNull(expiryDate, "expiryDate");
        fullName = fullName.trim();
        documentNumber = normalizeNumber(documentNumber);
        if (fullName.isEmpty()) {
            throw new IllegalArgumentException("fullName cannot be blank");
        }
        if (documentNumber.isEmpty()) {
            throw new IllegalArgumentException("documentNumber cannot be blank");
        }
    }

    public boolean isExpiredOn(LocalDate referenceDate) {
        Objects.requireNonNull(referenceDate, "referenceDate");
        return expiryDate.isBefore(referenceDate);
    }

    public static String normalizeNumber(String rawNumber) {
        Objects.requireNonNull(rawNumber, "documentNumber");
        return rawNumber.trim().toUpperCase();
    }
}

