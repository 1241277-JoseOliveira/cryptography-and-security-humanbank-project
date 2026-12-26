package com.humanchain.issuer;

import com.humanchain.util.Hashing;

import java.math.BigInteger;
import java.time.Clock;
import java.time.LocalDate;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Simulates the trusted credential issuer that validates fictional citizen documents,
 * prevents duplicate issuance per person, and signs credentials blindly via RSA.
 *
 * <p><strong>Privacy Design &amp; Impact:</strong> To enforce one credential per document
 * without maintaining a database of personal identities linked to credentials, the issuer stores
 * only {@code SHA-256("doc-id:" + normalizedDocumentNumber)} in {@code issuedDocumentHashes}.
 * Name, expiry date, and plaintext document numbers are never persisted in the issuance set, and
 * blind signing ensures the issuer cannot correlate any issued blind signature with the resulting
 * unblinded credential. <em>Residual privacy impact:</em> because document numbers have structured,
 * relatively low entropy, an attacker who steals {@code issuedDocumentHashes} and guesses a specific
 * citizen's document number can test offline whether that citizen requested a credential (though
 * still without linking them to any on-chain commitment or application account).
 */
public class CredentialIssuer {

    private static final String DOC_HASH_PREFIX = "doc-id:";

    private final DocumentRegistry documentRegistry;
    private final RsaPublicKey publicKey;
    private final RsaPrivateKey privateKey;
    private final Clock clock;
    private final Set<String> issuedDocumentHashes = new HashSet<>();

    public CredentialIssuer(DocumentRegistry documentRegistry) {
        this(documentRegistry, RsaBlindSignature.generateKeyPair(), Clock.systemDefaultZone());
    }

    public CredentialIssuer(DocumentRegistry documentRegistry, Clock clock) {
        this(documentRegistry, RsaBlindSignature.generateKeyPair(), clock);
    }

    public CredentialIssuer(
            DocumentRegistry documentRegistry,
            RsaBlindSignature.RsaKeyPair keyPair,
            Clock clock) {
        this(documentRegistry, keyPair, clock, Set.of());
    }

    public CredentialIssuer(
            DocumentRegistry documentRegistry,
            RsaBlindSignature.RsaKeyPair keyPair,
            Clock clock,
            Set<String> previouslyIssuedDocumentHashes) {
        this.documentRegistry = Objects.requireNonNull(documentRegistry, "documentRegistry");
        Objects.requireNonNull(keyPair, "keyPair");
        this.publicKey = keyPair.publicKey();
        this.privateKey = keyPair.privateKey();
        this.clock = Objects.requireNonNull(clock, "clock");
        this.issuedDocumentHashes.addAll(Objects.requireNonNull(previouslyIssuedDocumentHashes, "previouslyIssuedDocumentHashes"));
    }

    /**
     * Validates the fictional document, rejects duplicate issuance for the same document number,
     * and produces a blind RSA signature without learning the underlying credential.
     */
    public BigInteger issueBlindCredential(SimulatedDocument presentedDocument, BigInteger blindedMessage) {
        Objects.requireNonNull(presentedDocument, "presentedDocument");
        Objects.requireNonNull(blindedMessage, "blindedMessage");

        LocalDate today = LocalDate.now(clock);
        if (!documentRegistry.isValid(presentedDocument, today)) {
            throw new InvalidDocumentException(
                    "Simulated document is unknown, mismatched, or expired: "
                            + presentedDocument.documentNumber());
        }

        String docHash = hashDocumentNumber(presentedDocument.documentNumber());
        if (issuedDocumentHashes.contains(docHash)) {
            throw new DuplicateCredentialException(
                    "A credential has already been issued for this document.");
        }

        BigInteger blindSignature = RsaBlindSignature.blindSign(blindedMessage, privateKey);
        issuedDocumentHashes.add(docHash);
        return blindSignature;
    }

    /** Issues a blind signature without document validation to demonstrate a compromised issuer. */
    public BigInteger simulateMaliciousBlindIssuance(BigInteger blindedMessage) {
        Objects.requireNonNull(blindedMessage, "blindedMessage");
        return RsaBlindSignature.blindSign(blindedMessage, privateKey);
    }

    public RsaPublicKey getPublicKey() {
        return publicKey;
    }

    public int issuedCount() {
        return issuedDocumentHashes.size();
    }

    public boolean hasIssuedForDocumentNumber(String documentNumber) {
        if (documentNumber == null) {
            return false;
        }
        return issuedDocumentHashes.contains(hashDocumentNumber(documentNumber));
    }

    public Set<String> getIssuedDocumentHashes() {
        return Collections.unmodifiableSet(issuedDocumentHashes);
    }

    public static String hashDocumentNumber(String documentNumber) {
        return Hashing.sha256Hex(DOC_HASH_PREFIX + SimulatedDocument.normalizeNumber(documentNumber));
    }
}

