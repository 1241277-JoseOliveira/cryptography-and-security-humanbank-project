package com.humanchain.issuer;

import com.humanchain.util.Hashing;

import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Registry of multiple independent trusted issuers enforcing a {@code k-of-n} approval quorum
 * before accepting a commitment. Reduces single-issuer trust and mitigates the
 * malicious-issuer attack.
 */
public class MultiIssuerRegistry {

    private final Map<String, RsaPublicKey> issuersById;
    private final int requiredApprovals;

    public MultiIssuerRegistry(Map<String, RsaPublicKey> issuers, int requiredApprovals) {
        Objects.requireNonNull(issuers, "issuers");
        if (issuers.isEmpty()) {
            throw new IllegalArgumentException("At least one issuer must be configured.");
        }
        int minMajority = (issuers.size() / 2) + 1;
        if (requiredApprovals < minMajority || requiredApprovals > issuers.size()) {
            throw new IllegalArgumentException(
                    "requiredApprovals must be a strict majority (" + minMajority
                            + ".." + issuers.size() + " for " + issuers.size() + " issuers).");
        }

        Map<String, RsaPublicKey> copy = new LinkedHashMap<>();
        Set<RsaPublicKey> seenKeys = new HashSet<>();
        for (Map.Entry<String, RsaPublicKey> entry : issuers.entrySet()) {
            String id = entry.getKey();
            RsaPublicKey key = entry.getValue();
            if (id == null || id.isBlank()) {
                throw new IllegalArgumentException("Issuer ID cannot be null or blank.");
            }
            Objects.requireNonNull(key, "Public key cannot be null for issuer: " + id);
            if (!seenKeys.add(key)) {
                throw new IllegalArgumentException("Duplicate issuer public key detected for: " + id);
            }
            copy.put(id, key);
        }
        this.issuersById = Collections.unmodifiableMap(copy);
        this.requiredApprovals = requiredApprovals;
    }

    /**
     * Counts distinct trusted issuers whose valid signature binds to {@code commitment}.
     */
    public int countValidApprovals(String commitment, List<SignedCredential> credentials) {
        if (commitment == null || commitment.isBlank() || credentials == null || credentials.isEmpty()) {
            return 0;
        }
        Set<String> matchedIssuers = new HashSet<>();
        for (SignedCredential credential : credentials) {
            if (credential == null || !Hashing.constantTimeEquals(commitment, credential.payload())) {
                continue;
            }
            for (Map.Entry<String, RsaPublicKey> issuer : issuersById.entrySet()) {
                String issuerId = issuer.getKey();
                if (matchedIssuers.contains(issuerId)) {
                    continue;
                }
                if (CredentialVerifier.verify(credential, issuer.getValue())) {
                    matchedIssuers.add(issuerId);
                    break;
                }
            }
        }
        return matchedIssuers.size();
    }

    /**
     * Returns {@code true} if at least {@code requiredApprovals} distinct trusted issuers signed
     * {@code commitment}.
     */
    public boolean verifyQuorum(String commitment, List<SignedCredential> credentials) {
        return countValidApprovals(commitment, credentials) >= requiredApprovals;
    }

    public int getRequiredApprovals() {
        return requiredApprovals;
    }

    public int getTotalIssuers() {
        return issuersById.size();
    }

    public Map<String, RsaPublicKey> getIssuers() {
        return issuersById;
    }
}
