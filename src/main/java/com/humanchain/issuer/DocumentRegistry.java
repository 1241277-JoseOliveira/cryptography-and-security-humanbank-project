package com.humanchain.issuer;

import java.time.LocalDate;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * In-memory database of fictional simulated documents used by the issuer to verify identity claims.
 */
public class DocumentRegistry {

    private final Map<String, SimulatedDocument> documents = new HashMap<>();

    public void registerDocument(SimulatedDocument document) {
        Objects.requireNonNull(document, "document");
        documents.put(document.documentNumber(), document);
    }

    public Optional<SimulatedDocument> findByNumber(String documentNumber) {
        if (documentNumber == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(documents.get(SimulatedDocument.normalizeNumber(documentNumber)));
    }

    /**
     * Validates that the presented document exists in the simulated database, matches the registered
     * holder name and expiry date, and is not expired on {@code referenceDate}.
     */
    public boolean isValid(SimulatedDocument presented, LocalDate referenceDate) {
        if (presented == null || referenceDate == null) {
            return false;
        }
        SimulatedDocument stored = documents.get(presented.documentNumber());
        if (stored == null) {
            return false;
        }
        return stored.fullName().equalsIgnoreCase(presented.fullName())
                && stored.expiryDate().equals(presented.expiryDate())
                && !stored.isExpiredOn(referenceDate);
    }

    public int size() {
        return documents.size();
    }

    /**
     * Creates a registry pre-populated with clearly fictional documents for demos and CLI exploration.
     */
    public static DocumentRegistry createSampleRegistry() {
        DocumentRegistry registry = new DocumentRegistry();
        LocalDate futureExpiry = LocalDate.now().plusYears(3);
        registry.registerDocument(new SimulatedDocument("Ana Fictional", "PT-SIM-0001", futureExpiry));
        registry.registerDocument(new SimulatedDocument("Bruno Exemplo", "PT-SIM-0002", futureExpiry));
        registry.registerDocument(new SimulatedDocument("Carla Teste", "PT-SIM-0003", futureExpiry));
        registry.registerDocument(new SimulatedDocument("Diogo Expirado", "PT-SIM-0004", LocalDate.now().minusDays(1)));
        return registry;
    }
}

