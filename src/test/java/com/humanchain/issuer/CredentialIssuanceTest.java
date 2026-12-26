package com.humanchain.issuer;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CredentialIssuanceTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Clock FIXED_CLOCK = Clock.fixed(
            Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

    private DocumentRegistry registry;
    private CredentialIssuer issuer;
    private SimulatedDocument validAlice;
    private SimulatedDocument validBob;
    private SimulatedDocument validCarol;
    private SimulatedDocument expiredDoc;

    @BeforeEach
    void setUp() {
        registry = new DocumentRegistry();
        validAlice = new SimulatedDocument("Alice Fictional", "PT-SIM-101", TODAY.plusYears(2));
        validBob = new SimulatedDocument("Bob Fictional", "PT-SIM-102", TODAY.plusYears(2));
        validCarol = new SimulatedDocument("Carol Fictional", "PT-SIM-103", TODAY.plusYears(2));
        expiredDoc = new SimulatedDocument("Eva Expired", "PT-SIM-999", TODAY.minusDays(1));

        registry.registerDocument(validAlice);
        registry.registerDocument(validBob);
        registry.registerDocument(validCarol);
        registry.registerDocument(expiredDoc);

        issuer = new CredentialIssuer(registry, FIXED_CLOCK);
    }

    @Test
    void validSimulatedDocumentReceivesVerifiableBlindCredential() {
        String payload = "credential-secret-commit-alice";
        RsaBlindSignature.BlindedRequest blinded = RsaBlindSignature.blind(payload, issuer.getPublicKey());

        BigInteger blindSig = issuer.issueBlindCredential(validAlice, blinded.blindedMessage());
        SignedCredential credential = RsaBlindSignature.unblind(
                payload, blindSig, blinded.blindingFactor(), issuer.getPublicKey());

        assertTrue(CredentialVerifier.verify(credential, issuer.getPublicKey()));
        assertEquals(1, issuer.issuedCount());
    }

    @Test
    void unknownMismatchedAndExpiredDocumentsAreRejected() {
        RsaBlindSignature.BlindedRequest req = RsaBlindSignature.blind("c1", issuer.getPublicKey());

        SimulatedDocument unknown = new SimulatedDocument("Unknown Person", "PT-SIM-000", TODAY.plusYears(1));
        assertThrows(InvalidDocumentException.class,
                () -> issuer.issueBlindCredential(unknown, req.blindedMessage()));

        SimulatedDocument wrongName = new SimulatedDocument("Wrong Name", "PT-SIM-101", TODAY.plusYears(2));
        assertThrows(InvalidDocumentException.class,
                () -> issuer.issueBlindCredential(wrongName, req.blindedMessage()));

        SimulatedDocument wrongExpiry = new SimulatedDocument("Alice Fictional", "PT-SIM-101", TODAY.plusYears(5));
        assertThrows(InvalidDocumentException.class,
                () -> issuer.issueBlindCredential(wrongExpiry, req.blindedMessage()));

        assertThrows(InvalidDocumentException.class,
                () -> issuer.issueBlindCredential(expiredDoc, req.blindedMessage()));

        assertEquals(0, issuer.issuedCount());
    }

    @Test
    void secondRequestWithSameDocumentIsRejectedAndNoPiiIsStoredInIssuedSet() {
        RsaBlindSignature.BlindedRequest req1 = RsaBlindSignature.blind("cred-1", issuer.getPublicKey());
        issuer.issueBlindCredential(validAlice, req1.blindedMessage());

        SimulatedDocument sameNumberDifferentCase = new SimulatedDocument(
                "Alice Fictional", " pt-sim-101 ", TODAY.plusYears(2));
        RsaBlindSignature.BlindedRequest req2 = RsaBlindSignature.blind("cred-2", issuer.getPublicKey());

        assertThrows(DuplicateCredentialException.class,
                () -> issuer.issueBlindCredential(sameNumberDifferentCase, req2.blindedMessage()));
        assertEquals(1, issuer.issuedCount());
        assertTrue(issuer.hasIssuedForDocumentNumber("PT-SIM-101"));

        for (String stored : issuer.getIssuedDocumentHashes()) {
            assertEquals(64, stored.length());
            assertFalse(stored.contains("PT-SIM-101"));
            assertFalse(stored.contains("Alice"));
        }
    }

    @Test
    void issuerCannotLinkBlindSignaturesToFinalUnblindedCredentials() {
        List<SimulatedDocument> users = List.of(validAlice, validBob, validCarol);
        List<String> payloads = List.of("cred-A", "cred-B", "cred-C");

        List<BigInteger> seenByIssuerBlindedMsgs = new ArrayList<>();
        List<BigInteger> seenByIssuerBlindSigs = new ArrayList<>();
        List<SignedCredential> finalCredentials = new ArrayList<>();

        for (int i = 0; i < users.size(); i++) {
            RsaBlindSignature.BlindedRequest req = RsaBlindSignature.blind(
                    payloads.get(i), issuer.getPublicKey());
            BigInteger blindSig = issuer.issueBlindCredential(users.get(i), req.blindedMessage());
            SignedCredential unblinded = RsaBlindSignature.unblind(
                    payloads.get(i), blindSig, req.blindingFactor(), issuer.getPublicKey());

            seenByIssuerBlindedMsgs.add(req.blindedMessage());
            seenByIssuerBlindSigs.add(blindSig);
            finalCredentials.add(unblinded);

            // Blinded message differs from raw credential hash, and blind signature differs from unblinded signature
            BigInteger m = RsaBlindSignature.hashCredential(payloads.get(i), issuer.getPublicKey().modulus());
            assertNotEquals(m, req.blindedMessage());
            assertNotEquals(blindSig, unblinded.signature());
        }

        // Even if final credentials are shuffled and presented later, all verify against the issuer public key,
        // and applying the issuer's public key to blind signatures does not match any unblinded payload hash.
        List<SignedCredential> shuffled = new ArrayList<>(finalCredentials);
        Collections.shuffle(shuffled);
        for (SignedCredential cred : shuffled) {
            assertTrue(CredentialVerifier.verify(cred, issuer.getPublicKey()));
            BigInteger credHash = RsaBlindSignature.hashCredential(cred.payload(), issuer.getPublicKey().modulus());
            for (BigInteger blindSig : seenByIssuerBlindSigs) {
                BigInteger recoveredFromBlind = blindSig.modPow(
                        issuer.getPublicKey().publicExponent(),
                        issuer.getPublicKey().modulus());
                assertNotEquals(credHash, recoveredFromBlind);
            }
        }
        assertEquals(3, seenByIssuerBlindedMsgs.size());
    }

    @Test
    void invalidOrOtherIssuerSignaturesAreRejected() {
        String payload = "cred-valid-alice";
        RsaBlindSignature.BlindedRequest req = RsaBlindSignature.blind(payload, issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(validAlice, req.blindedMessage());
        SignedCredential validCred = RsaBlindSignature.unblind(
                payload, blindSig, req.blindingFactor(), issuer.getPublicKey());

        assertTrue(CredentialVerifier.verify(validCred, issuer.getPublicKey()));

        // Tampered payload
        SignedCredential tamperedPayload = new SignedCredential("cred-tampered", validCred.signature());
        assertFalse(CredentialVerifier.verify(tamperedPayload, issuer.getPublicKey()));

        // Tampered signature
        SignedCredential tamperedSig = new SignedCredential(
                payload, validCred.signature().add(BigInteger.ONE));
        assertFalse(CredentialVerifier.verify(tamperedSig, issuer.getPublicKey()));

        // Degenerate signatures (0, 1, n - 1)
        BigInteger n = issuer.getPublicKey().modulus();
        assertFalse(CredentialVerifier.verify(new SignedCredential(payload, BigInteger.ZERO), issuer.getPublicKey()));
        assertFalse(CredentialVerifier.verify(new SignedCredential(payload, BigInteger.ONE), issuer.getPublicKey()));
        assertFalse(CredentialVerifier.verify(
                new SignedCredential(payload, n.subtract(BigInteger.ONE)), issuer.getPublicKey()));

        // Different issuer's public key
        CredentialIssuer otherIssuer = new CredentialIssuer(registry, FIXED_CLOCK);
        assertFalse(CredentialVerifier.verify(validCred, otherIssuer.getPublicKey()));
    }
}

