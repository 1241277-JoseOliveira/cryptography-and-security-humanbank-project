package com.humanchain.security;

import com.humanchain.chain.Block;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.ChainTamperer;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityAttacksTest {

    @Test
    void sybilAttackIsBlockedAtIssuerBlockchainAndApplicationLayers() {
        AttackReport report = AttackDemonstrations.demonstrateSybilAttack();
        assertEquals("ATK-01", report.id());
        assertTrue(report.blocked());
        assertTrue(report.outcome().contains("issuerDuplicateBlocked=true"));
        assertTrue(report.outcome().contains("chainDuplicateBlocked=true"));
        assertTrue(report.outcome().contains("appDuplicateBlocked=true"));
        assertTrue(report.outcome().contains("commitmentHijackBlocked=true"));
        assertTrue(report.format().contains("BLOCKED"));
    }

    @Test
    void replayAttackIsBlockedOnSameAndDifferentApplications() {
        AttackReport report = AttackDemonstrations.demonstrateReplayAttack();
        assertEquals("ATK-02", report.id());
        assertTrue(report.blocked());
        assertTrue(report.outcome().contains("initialLoginAccepted=true"));
        assertTrue(report.outcome().contains("replaySameAppAccepted=false"));
        assertTrue(report.outcome().contains("replayCrossAppAccepted=false"));
    }

    @Test
    void chainTamperingShowsDetectionAndProofOfWorkRewriteCost() {
        AttackReport report = AttackDemonstrations.demonstrateChainTamperingAttack(2);
        assertEquals("ATK-03", report.id());
        assertTrue(report.blocked());
        assertTrue(report.outcome().contains("initialValid=true"));
        assertTrue(report.outcome().contains("unminedEditDetectedAt=#1"));
        assertTrue(report.outcome().contains("singleRemineDetectedAt=#2"));
        assertTrue(report.outcome().contains("difficulty=2"));
        assertTrue(report.outcome().contains("offlineFullRewriteValid=true"));
        assertTrue(report.explanation().contains("distributed consensus"));
    }

    @Test
    void negativeTamperingDifficultyIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> AttackDemonstrations.demonstrateChainTamperingAttack(-1));
    }

    @Test
    void forgedUntrustedAndReusedCredentialsAreAllBlocked() {
        AttackReport report = AttackDemonstrations.demonstrateForgedCredentialAttack();
        assertEquals("ATK-04", report.id());
        assertTrue(report.blocked());
        assertTrue(report.outcome().contains("forgedSigBlocked=true"));
        assertTrue(report.outcome().contains("untrustedIssuerBlocked=true"));
        assertTrue(report.outcome().contains("reusedCredentialBlocked=true"));
    }

    @Test
    void maliciousIssuerCanMintBotsButCannotLinkBlindSignatures() {
        AttackReport report = AttackDemonstrations.demonstrateMaliciousIssuerAttack();
        assertEquals("ATK-05", report.id());
        assertFalse(report.blocked());
        assertTrue(report.outcome().contains("botCredentialAcceptedOnChain=true"));
        assertTrue(report.outcome().contains("issuerLinkedBlindSigToCredential=false"));
        assertTrue(report.outcome().contains("totalHumansReportedOnChain=3"));
        assertTrue(report.explanation().contains("MultiIssuerRegistry"));
    }

    @Test
    void credentialSellingAttackIsDocumentedHonestly() {
        AttackReport report = AttackDemonstrations.documentCredentialSellingAttack();
        assertEquals("ATK-06", report.id());
        assertFalse(report.blocked());
        assertTrue(report.outcome().contains("DOCUMENTED"));
        assertTrue(report.explanation().contains("signing oracle"));
        assertTrue(report.format().contains("NOT FULLY BLOCKED / DOCUMENTED"));
    }

    @Test
    void runAllReturnsCompleteSetOfAttackReportsInOrder() {
        List<AttackReport> reports = AttackDemonstrations.runAll(1);
        assertEquals(6, reports.size());
        assertEquals(
                List.of("ATK-01", "ATK-02", "ATK-03", "ATK-04", "ATK-05", "ATK-06"),
                reports.stream().map(AttackReport::id).toList());
        for (AttackReport report : reports) {
            assertFalse(report.name().isBlank());
            assertFalse(report.description().isBlank());
            assertFalse(report.outcome().isBlank());
            assertFalse(report.explanation().isBlank());
            assertFalse(report.format().isBlank());
        }
    }

    @Test
    void chainTampererRejectsOutOfRangeIndices() {
        Blockchain chain = new Blockchain(0);
        Block dummy = new Block(0, 0L, "0".repeat(64), List.of());
        assertThrows(IndexOutOfBoundsException.class,
                () -> ChainTamperer.replaceBlockForSimulation(chain, -1, dummy));
        assertThrows(IndexOutOfBoundsException.class,
                () -> ChainTamperer.replaceBlockForSimulation(chain, 1, dummy));
    }
}
