package com.humanchain.chain;

import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.wallet.UserWallet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CommitmentRegistrationTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Clock FIXED_CLOCK = Clock.fixed(
            Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

    private DocumentRegistry registry;
    private CredentialIssuer issuer;
    private SimulatedDocument alice;
    private SimulatedDocument bob;
    private Blockchain blockchain;

    @BeforeEach
    void setUp() {
        registry = new DocumentRegistry();
        alice = new SimulatedDocument("Alice Fictional", "PT-SIM-401", TODAY.plusYears(2));
        bob = new SimulatedDocument("Bob Fictional", "PT-SIM-402", TODAY.plusYears(2));
        registry.registerDocument(alice);
        registry.registerDocument(bob);

        issuer = new CredentialIssuer(registry, FIXED_CLOCK);
        blockchain = new Blockchain(1, issuer.getPublicKey());
    }

    private SignedCredential issueForWallet(SimulatedDocument doc, UserWallet wallet) {
        RsaBlindSignature.BlindedRequest req = wallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(doc, req.blindedMessage());
        return wallet.receiveBlindSignature(blindSig, req, issuer.getPublicKey());
    }

    @Test
    void walletRegistersCommitmentWithValidCredentialAndMinesIntoValidBlock() {
        UserWallet aliceWallet = UserWallet.generate();
        issueForWallet(alice, aliceWallet);

        aliceWallet.registerOn(blockchain);
        assertEquals(1, blockchain.pendingCount());
        assertTrue(blockchain.containsCommitment(aliceWallet.getCommitment()));

        Block mined = blockchain.mineBlock();
        assertEquals(1, mined.getIndex());
        assertEquals(1, blockchain.totalCommitments());
        assertTrue(blockchain.validate().valid());

        Optional<MerkleInclusionProof> proof = blockchain.generateInclusionProof(aliceWallet.getCommitment());
        assertTrue(proof.isPresent());
        assertTrue(blockchain.verifyInclusionProof(aliceWallet.getCommitment(), proof.get()));
    }

    @Test
    void duplicateCommitmentsAreRejectedWhilePendingAndAfterMining() {
        UserWallet aliceWallet = UserWallet.generate();
        SignedCredential cred = issueForWallet(alice, aliceWallet);

        blockchain.registerCommitment(aliceWallet.getCommitment(), cred);
        assertThrows(DuplicateCommitmentException.class,
                () -> blockchain.registerCommitment(aliceWallet.getCommitment(), cred));

        blockchain.mineBlock();
        assertThrows(DuplicateCommitmentException.class,
                () -> blockchain.registerCommitment(aliceWallet.getCommitment(), cred));
        assertEquals(1, blockchain.totalCommitments());
    }

    @Test
    void invalidUntrustedMissingOrMismatchedCredentialsAreRejected() {
        UserWallet aliceWallet = UserWallet.generate();
        UserWallet bobWallet = UserWallet.generate();
        SignedCredential aliceCred = issueForWallet(alice, aliceWallet);

        // Missing or blank inputs
        assertThrows(InvalidCredentialException.class,
                () -> blockchain.registerCommitment(null, aliceCred));
        assertThrows(InvalidCredentialException.class,
                () -> blockchain.registerCommitment("   ", aliceCred));
        assertThrows(InvalidCredentialException.class,
                () -> blockchain.registerCommitment(aliceWallet.getCommitment(), null));

        // Credential signed for Alice cannot register Bob's commitment
        assertThrows(InvalidCredentialException.class,
                () -> blockchain.registerCommitment(bobWallet.getCommitment(), aliceCred));

        // Tampered signature
        SignedCredential tampered = new SignedCredential(
                aliceWallet.getCommitment(), aliceCred.signature().add(BigInteger.ONE));
        assertThrows(InvalidCredentialException.class,
                () -> blockchain.registerCommitment(aliceWallet.getCommitment(), tampered));

        // Credential signed by a rogue / untrusted issuer
        CredentialIssuer rogueIssuer = new CredentialIssuer(registry, FIXED_CLOCK);
        RsaBlindSignature.BlindedRequest rogueReq = bobWallet.createBlindedRequest(rogueIssuer.getPublicKey());
        BigInteger rogueBlindSig = rogueIssuer.issueBlindCredential(bob, rogueReq.blindedMessage());
        SignedCredential rogueCred = bobWallet.receiveBlindSignature(
                rogueBlindSig, rogueReq, rogueIssuer.getPublicKey());
        assertThrows(InvalidCredentialException.class,
                () -> blockchain.registerCommitment(bobWallet.getCommitment(), rogueCred));

        assertEquals(0, blockchain.pendingCount());
        assertFalse(blockchain.containsCommitment(aliceWallet.getCommitment()));
        assertFalse(blockchain.containsCommitment(bobWallet.getCommitment()));
    }

    @Test
    void lowLevelAddCommitmentIsBlockedWhenTrustedIssuerIsConfigured() {
        assertThrows(IllegalStateException.class,
                () -> blockchain.addCommitment("unverified-commitment"));
    }

    @Test
    void registerCommitmentRequiresConfiguredTrustedIssuer() {
        Blockchain rawChain = new Blockchain(1);
        UserWallet wallet = UserWallet.generate();
        SignedCredential cred = issueForWallet(alice, wallet);
        assertThrows(IllegalStateException.class,
                () -> rawChain.registerCommitment(wallet.getCommitment(), cred));
    }
}
