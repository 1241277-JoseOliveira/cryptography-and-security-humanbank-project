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

        RegistrationRequest aliceForumReq = aliceWallet.createRegistrationRequest(
                forum.createRegistrationChallenge(), blockchain);
        RegistrationRequest aliceVotingReq = aliceWallet.createRegistrationRequest(
                voting.createRegistrationChallenge(), blockchain);

        RegisteredAccount forumAccount = forum.register(aliceForumReq);
        RegisteredAccount votingAccount = voting.register(aliceVotingReq);

        assertEquals(1, forum.accountCount());
        assertEquals(1, voting.accountCount());
        assertNotEquals(forumAccount.nullifier(), votingAccount.nullifier());
        assertNotEquals(forumAccount.authPublicKey(), votingAccount.authPublicKey());
        assertTrue(forum.isRegistered(forumAccount.nullifier()));

        // Second registration with same secret/nullifier in the same app is rejected
        RegistrationRequest duplicateReq = aliceWallet.createRegistrationRequest(
                forum.createRegistrationChallenge(), blockchain);
        assertThrows(DuplicateNullifierException.class, () -> forum.register(duplicateReq));

        // Replaying a consumed registration nonce is rejected
        assertThrows(MembershipProofException.class, () -> forum.register(aliceForumReq));

        assertEquals(1, forum.accountCount());
    }

    @Test
    void botWithoutIdentityKeyCannotHijackPublicCommitmentOnChain() {
        HumanChainApp forum = new HumanChainApp("forum-app", blockchain, FIXED_CLOCK, 60_000L);
        UserWallet botWallet = UserWallet.generate();

        MerkleInclusionProof aliceProof = blockchain.generateInclusionProof(aliceWallet.getCommitment()).orElseThrow();
        RegistrationChallenge botChallenge = forum.createRegistrationChallenge();

        // Attempt 1: bot pairs Alice's commitment with the bot's own identity key & signature
        RegistrationRequest spoofedIdentity = new RegistrationRequest(
                aliceWallet.getCommitment(),
                aliceProof,
                botWallet.generateNullifier("forum-app"),
                botWallet.getOrCreateAppPublicKey("forum-app"),
                botWallet.getIdentityPublicKey(),
                botWallet.getRevocationHash(),
                botChallenge.nonce(),
                new byte[64]);
        assertThrows(MembershipProofException.class, () -> forum.register(spoofedIdentity));

        // Attempt 2: bot supplies Alice's real identity public key & revocation hash, but fake signature
        RegistrationChallenge botChallenge2 = forum.createRegistrationChallenge();
        RegistrationRequest forgedOwnershipSig = new RegistrationRequest(
                aliceWallet.getCommitment(),
                aliceProof,
                botWallet.generateNullifier("forum-app"),
                botWallet.getOrCreateAppPublicKey("forum-app"),
                aliceWallet.getIdentityPublicKey(),
                aliceWallet.getRevocationHash(),
                botChallenge2.nonce(),
                new byte[64]);
        assertThrows(MembershipProofException.class, () -> forum.register(forgedOwnershipSig));

        // True owner Alice is NOT locked out and can still register & authenticate
        RegistrationRequest aliceReq = aliceWallet.createRegistrationRequest(
                forum.createRegistrationChallenge(), blockchain);
        forum.register(aliceReq);
        AuthChallenge authChallenge = forum.createChallenge(aliceReq.nullifier());
        assertTrue(forum.verifyChallengeResponse(aliceWallet.signChallenge(authChallenge)));
        assertEquals(1, forum.accountCount());

        botWallet.destroy();
    }

    @Test
    void challengeResponseAuthenticatesWithEd25519AndRejectsReplayTamperingAndWrongApp() {
        HumanChainApp forum = new HumanChainApp("forum-app", blockchain, FIXED_CLOCK, 60_000L);
        HumanChainApp voting = new HumanChainApp("voting-app", blockchain, FIXED_CLOCK, 60_000L);

        RegistrationRequest aliceForumReq = aliceWallet.createRegistrationRequest(
                forum.createRegistrationChallenge(), blockchain);
        RegistrationRequest aliceVotingReq = aliceWallet.createRegistrationRequest(
                voting.createRegistrationChallenge(), blockchain);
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
        RegistrationRequest bobForumReq = bobWallet.createRegistrationRequest(
                forum.createRegistrationChallenge(), blockchain);
        forum.register(bobForumReq);
        assertThrows(IllegalArgumentException.class, () -> bobWallet.signChallenge(challenge3));

        // Swapping nullifier with Bob's signature fails verification against Alice's public key
        AuthChallenge bobChallenge = forum.createChallenge(bobForumReq.nullifier());
        AuthResponse bobResp = bobWallet.signChallenge(bobChallenge);
        AuthResponse spoofedAliceResp = new AuthResponse(
                challenge3.appId(), challenge3.nullifier(), challenge3.nonce(), bobResp.signature());
        assertFalse(forum.verifyChallengeResponse(spoofedAliceResp));

        // Expired login & registration challenges fail
        MutableClock mutableClock = new MutableClock(BASE_INSTANT);
        HumanChainApp expiringApp = new HumanChainApp("expiring-app", blockchain, mutableClock, 5_000L);
        RegistrationChallenge expiredRegChallenge = expiringApp.createRegistrationChallenge();
        RegistrationRequest expiredRegReq = aliceWallet.createRegistrationRequest(expiredRegChallenge, blockchain);
        mutableClock.advance(Duration.ofSeconds(10));
        assertThrows(MembershipProofException.class, () -> expiringApp.register(expiredRegReq));

        RegistrationRequest aliceExpReq = aliceWallet.createRegistrationRequest(
                expiringApp.createRegistrationChallenge(), blockchain);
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
                () -> ghostWallet.createRegistrationRequest(forum.createRegistrationChallenge(), blockchain));

        // Reusing Alice's Merkle proof with an invented commitment fails verification
        MerkleInclusionProof aliceProof = blockchain.generateInclusionProof(aliceWallet.getCommitment()).orElseThrow();
        RegistrationChallenge c1 = forum.createRegistrationChallenge();
        RegistrationRequest ghostReq = new RegistrationRequest(
                ghostWallet.getCommitment(),
                aliceProof,
                ghostWallet.generateNullifier("forum-app"),
                ghostWallet.getOrCreateAppPublicKey("forum-app"),
                ghostWallet.getIdentityPublicKey(),
                ghostWallet.getRevocationHash(),
                c1.nonce(),
                new byte[64]);
        assertThrows(MembershipProofException.class, () -> forum.register(ghostReq));

        // Tampered Merkle proof step fails verification even with a valid ownership signature
        RegistrationRequest validReq = aliceWallet.createRegistrationRequest(
                forum.createRegistrationChallenge(), blockchain);
        MerkleStep originalStep = validReq.inclusionProof().steps().get(0);
        MerkleInclusionProof tamperedProof = new MerkleInclusionProof(
                validReq.inclusionProof().blockIndex(),
                validReq.inclusionProof().merkleRoot(),
                List.of(new MerkleStep("0".repeat(64), originalStep.siblingDirection())));
        RegistrationRequest tamperedReq = new RegistrationRequest(
                validReq.commitment(),
                tamperedProof,
                validReq.nullifier(),
                validReq.authPublicKey(),
                validReq.identityPublicKey(),
                validReq.revocationHash(),
                validReq.registrationNonce(),
                validReq.ownershipSignature());
        assertThrows(MembershipProofException.class, () -> forum.register(tamperedReq));
        assertEquals(0, forum.accountCount());

        ghostWallet.destroy();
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
