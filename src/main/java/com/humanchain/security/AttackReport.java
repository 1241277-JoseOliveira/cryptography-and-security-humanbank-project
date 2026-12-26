package com.humanchain.security;

import java.util.Objects;

/**
 * Structured outcome of an executed or documented security attack scenario.
 */
public record AttackReport(
        String id,
        String name,
        String description,
        boolean blocked,
        String outcome,
        String explanation) {

    public AttackReport {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(description, "description");
        Objects.requireNonNull(outcome, "outcome");
        Objects.requireNonNull(explanation, "explanation");
    }

    public String format() {
        String status = blocked ? "BLOCKED" : "NOT FULLY BLOCKED / DOCUMENTED";
        return "[" + id + "] " + name + " (" + status + ")\n"
                + "  Description: " + description + "\n"
                + "  Result:      " + outcome + "\n"
                + "  Explanation: " + explanation;
    }
}
