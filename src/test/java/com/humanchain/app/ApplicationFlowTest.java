package com.humanchain.app;

import com.humanchain.chain.Blockchain;
import com.humanchain.chain.MerkleInclusionProof;
import com.humanchain.chain.MerkleStep;
import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.wallet.UserWallet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ApplicationFlowTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Instant BASE_INSTANT = Instant.parse("2026-12-01T12:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(BASE_INSTANT, ZoneOffset.UTC);

    private DocumentRegistry registry;
    private CredentialIssuer issuer;
    private Blockchain blockchain;
    private UserWallet aliceWallet;
    private UserWallet bobWallet;

    @BeforeEach
    void setUp() {
        registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-501", TODAY.plusYears(2));
        SimulatedDocument bob = new SimulatedDocument("Bob Fictional", "PT-SIM-502", TODAY.plusYears(2));
        registry.registerDocument(alice);
        registry.registerDocument(bob);

        issuer = new CredentialIssuer(registry, FIXED_CLOCK);
        blockchain = new Blockchain(1, issuer.getPublicKey());

        aliceWallet = UserWallet.generate();
        bobWallet = UserWallet.generate();

        registerOnChain(alice, aliceWallet);
        registerOnChain(bob, bobWallet);
        blockchain.mineBlock();
    }

    private void registerOnChain(SimulatedDocument doc, UserWallet wallet) {
        RsaBlindSignature.BlindedRequest req = wallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(doc, req.blindedMessage());
        wallet.receiveBlindSignature(blindSig, req, issuer.getPublicKey());
        wallet.registerOn(blockchain);
    }

    @Test
    void nullifierIsDeterministicPerAppAndUnlinkableAcrossApps() {
        String forum1 = aliceWallet.generateNullifier("forum-app");
        String forum2 = aliceWallet.generateNullifier("forum-app");
        String voting = aliceWallet.generateNullifier("voting-app");
        String bobForum = bobWallet.generateNullifier("forum-app");

        assertEquals(64, forum1.length());
        assertEquals(forum1, forum2);
        assertNotEquals(forum1, voting);
        assertNotEquals(forum1, bobForum);

        PublicKey keyForum = aliceWallet.getOrCreateAppPublicKey("forum-app");
        PublicKey keyVoting = aliceWallet.getOrCreateAppPublicKey("voting-app");
        assertNotEquals(keyForum, keyVoting);
    }

    @Test
    void appAllowsOneAccountPerHumanAndAllowsSameHumanInDifferentApps() {
        HumanChainApp forum = new HumanChainApp("forum-app", blockchain, FIXED_CLOCK, 60_000L);
        HumanChainApp voting = new HumanChainApp("voting-app", blockchain, FIXED_CLOCK, 60_000L);

        RegistrationRequest aliceForumReq = aliceWallet.createRegistrationRequest("forum-app", blockchain);
        RegistrationRequest aliceVotingReq = aliceWallet.createRegistrationRequest("voting-app", blockchain);

        RegisteredAccount forumAccount = forum.register(aliceForumReq);
        RegisteredAccount votingAccount = voting.register(aliceVotingReq);

        assertEquals(1, forum.accountCount());
        assertEquals(1, voting.accountCount());
        assertNotEquals(forumAccount.nullifier(), votingAccount.nullifier());
        assertNotEquals(forumAccount.authPublicKey(), votingAccount.authPublicKey());
        assertTrue(forum.isRegistered(forumAccount.nullifier()));

        // Second registration with same secret/nullifier in the same app is rejected
        RegistrationRequest duplicateReq = aliceWallet.createRegistrationRequest("forum-app", blockchain);
        assertThrows(DuplicateNullifierException.class, () -> forum.register(duplicateReq));

        // Fabricating a different nullifier with the same commitment in the same app is also rejected
        RegistrationRequest spoofedNullifier = new RegistrationRequest(
                aliceForumReq.commitment(),
                aliceForumReq.inclusionProof(),
                "f".repeat(64),
                aliceForumReq.authPublicKey());
        assertThrows(DuplicateNullifierException.class, () -> forum.register(spoofedNullifier));
        assertEquals(1, forum.accountCount());
    }

    @Test
    void challengeResponseAuthenticatesWithEd25519AndRejectsReplayTamperingAndWrongApp() {
        HumanChainApp forum = new HumanChainApp("forum-app", blockchain, FIXED_CLOCK, 60_000L);
        HumanChainApp voting = new HumanChainApp("voting-app", blockchain, FIXED_CLOCK, 60_000L);

        RegistrationRequest aliceForumReq = aliceWallet.createRegistrationRequest("forum-app", blockchain);
        RegistrationRequest aliceVotingReq = aliceWallet.createRegistrationRequest("voting-app", blockchain);
        forum.register(aliceForumReq);
        voting.register(aliceVotingReq);

        // Valid authentication
        AuthChallenge challenge = forum.createChallenge(aliceForumReq.nullifier());
        AuthResponse response = aliceWallet.signChallenge(challenge);
        assertTrue(forum.verifyChallengeResponse(response));

        // Replay of the exact same response fails (single-use nonce)
        assertFalse(forum.verifyChallengeResponse(response));

        // Tampered signature fails
        AuthChallenge challenge2 = forum.createChallenge(aliceForumReq.nullifier());
        AuthResponse validResp2 = aliceWallet.signChallenge(challenge2);
        byte[] badSig = validResp2.signature();
        badSig[0] ^= 0x01;
        AuthResponse tamperedResp = new AuthResponse(
                validResp2.appId(), validResp2.nullifier(), validResp2.nonce(), badSig);
        assertFalse(forum.verifyChallengeResponse(tamperedResp));

        // Cross-app response is rejected
        AuthChallenge challenge3 = forum.createChallenge(aliceForumReq.nullifier());
        AuthResponse resp3 = aliceWallet.signChallenge(challenge3);
        assertFalse(voting.verifyChallengeResponse(resp3));

        // Bob (not registered in forum-app yet) cannot sign Alice's challenge
        assertThrows(IllegalStateException.class, () -> bobWallet.signChallenge(challenge3));

        // Even after Bob registers on forum-app with his own key, he cannot sign Alice's challenge
        RegistrationRequest bobForumReq = bobWallet.createRegistrationRequest("forum-app", blockchain);
        forum.register(bobForumReq);
        assertThrows(IllegalArgumentException.class, () -> bobWallet.signChallenge(challenge3));

        // Even if Bob signs Alice's nonce using his own account's key and swaps the nullifier,
        // the server rejects the response because Alice's public key does not verify it
        AuthChallenge bobChallenge = forum.createChallenge(bobForumReq.nullifier());
        AuthResponse bobResp = bobWallet.signChallenge(bobChallenge);
        AuthResponse spoofedAliceResp = new AuthResponse(
                challenge3.appId(), challenge3.nullifier(), challenge3.nonce(), bobResp.signature());
        assertFalse(forum.verifyChallengeResponse(spoofedAliceResp));

        // Expired challenge fails
        MutableClock mutableClock = new MutableClock(BASE_INSTANT);
        HumanChainApp expiringApp = new HumanChainApp("expiring-app", blockchain, mutableClock, 5_000L);
        RegistrationRequest aliceExpReq = aliceWallet.createRegistrationRequest("expiring-app", blockchain);
        expiringApp.register(aliceExpReq);

        AuthChallenge expChallenge = expiringApp.createChallenge(aliceExpReq.nullifier());
        AuthResponse expResponse = aliceWallet.signChallenge(expChallenge);
        mutableClock.advance(Duration.ofSeconds(10));
        assertFalse(expiringApp.verifyChallengeResponse(expResponse));
    }

    @Test
    void membershipProofRejectsInventedUnminedOrTamperedCommitments() {
        HumanChainApp forum = new HumanChainApp("forum-app", blockchain, FIXED_CLOCK, 60_000L);

        // Unregistered wallet (never mined into blockchain) cannot generate a valid proof
        UserWallet ghostWallet = UserWallet.generate();
        assertThrows(MembershipProofException.class,
                () -> ghostWallet.createRegistrationRequest("forum-app", blockchain));

        // Reusing Alice's Merkle proof with an invented commitment fails verification
        MerkleInclusionProof aliceProof = blockchain.generateInclusionProof(aliceWallet.getCommitment()).orElseThrow();
        RegistrationRequest fakeCommitmentReq = new RegistrationRequest(
                ghostWallet.getCommitment(),
                aliceProof,
                ghostWallet.generateNullifier("forum-app"),
                ghostWallet.getOrCreateAppPublicKey("forum-app"));
        assertThrows(MembershipProofException.class, () -> forum.register(fakeCommitmentReq));

        // Tampered Merkle proof step fails verification
        MerkleStep originalStep = aliceProof.steps().get(0);
        MerkleInclusionProof tamperedProof = new MerkleInclusionProof(
                aliceProof.blockIndex(),
                aliceProof.merkleRoot(),
                List.of(new MerkleStep("0".repeat(64), originalStep.siblingDirection())));
        RegistrationRequest tamperedReq = new RegistrationRequest(
                aliceWallet.getCommitment(),
                tamperedProof,
                aliceWallet.generateNullifier("forum-app"),
                aliceWallet.getOrCreateAppPublicKey("forum-app"));
        assertThrows(MembershipProofException.class, () -> forum.register(tamperedReq));
        assertEquals(0, forum.accountCount());
    }

    private static final class MutableClock extends Clock {
        private Instant current;

        private MutableClock(Instant initial) {
            this.current = initial;
        }

        private void advance(Duration duration) {
            this.current = this.current.plus(duration);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }
}
