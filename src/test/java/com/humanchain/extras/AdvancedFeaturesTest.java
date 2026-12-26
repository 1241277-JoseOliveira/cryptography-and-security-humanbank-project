package com.humanchain.extras;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.AuthResponse;
import com.humanchain.app.HumanChainApp;
import com.humanchain.app.MembershipProofException;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.DuplicateCommitmentException;
import com.humanchain.chain.InvalidCredentialException;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.MultiIssuerRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.RsaPublicKey;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.wallet.UserWallet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.math.BigInteger;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdvancedFeaturesTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Clock FIXED_CLOCK = Clock.fixed(
            Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

    private DocumentRegistry docRegistry;
    private SimulatedDocument alice;
    private SimulatedDocument botDoc;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        docRegistry = new DocumentRegistry();
        alice = new SimulatedDocument("Alice Fictional", "PT-SIM-901", TODAY.plusYears(2));
        botDoc = new SimulatedDocument("Bot Fictional", "PT-BOT-999", TODAY.plusYears(2));
        docRegistry.registerDocument(alice);
        docRegistry.registerDocument(botDoc);
    }

    private SignedCredential issue(CredentialIssuer issuer, SimulatedDocument doc, UserWallet wallet) {
        RsaBlindSignature.BlindedRequest req = wallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(doc, req.blindedMessage());
        return RsaBlindSignature.unblind(
                wallet.getCommitment(), blindSig, req.blindingFactor(), issuer.getPublicKey());
    }

    @Test
    void anonymousRevocationIsAuthenticatedAndBlocksFutureRegistrationAndPendingAuth() {
        CredentialIssuer issuer = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        Blockchain chain = new Blockchain(1, issuer.getPublicKey());
        RevocationRegistry revocationRegistry = new RevocationRegistry();

        UserWallet wallet = UserWallet.generate();
        SignedCredential cred = issue(issuer, alice, wallet);
        wallet.setCredential(cred);
        wallet.registerOn(chain);
        chain.mineBlock();

        // Wrong revocation secret or attacker identity key cannot revoke Alice's commitment
        UserWallet attacker = UserWallet.generate();
        assertFalse(revocationRegistry.revoke(
                wallet.getCommitment(), wallet.getIdentityPublicKey(), new byte[]{1, 2, 3}));
        assertFalse(revocationRegistry.revoke(
                wallet.getCommitment(), attacker.getIdentityPublicKey(), new byte[]{4, 5, 6}));
        assertFalse(revocationRegistry.isRevoked(wallet.getCommitment()));

        // Register on app A and prepare a valid auth response before revoking
        HumanChainApp appA = new HumanChainApp("app-a", chain, FIXED_CLOCK, 60_000L, revocationRegistry);
        HumanChainApp appB = new HumanChainApp("app-b", chain, FIXED_CLOCK, 60_000L, revocationRegistry);
        RegistrationRequest reqA = wallet.createRegistrationRequest(
                appA.createRegistrationChallenge(), chain);
        appA.register(reqA);
        AuthChallenge pendingChallenge = appA.createChallenge(reqA.nullifier());
        AuthResponse pendingResponse = wallet.signChallenge(pendingChallenge);

        // Save and reload wallet to confirm revocation works seamlessly after reopen
        Path walletFile = tempDir.resolve("alice.wallet");
        char[] pass = "revocation-test-pass!".toCharArray();
        wallet.saveEncrypted(walletFile, pass);
        UserWallet reloaded = UserWallet.loadEncrypted(walletFile, pass);
        assertEquals(wallet.getRevocationHash(), reloaded.getRevocationHash());

        // Authenticated anonymous self-revocation succeeds once; second revocation returns false
        assertTrue(reloaded.revokeOn(revocationRegistry));
        assertTrue(revocationRegistry.isRevoked(wallet.getCommitment()));
        assertEquals(1, revocationRegistry.revokedCount());
        assertFalse(reloaded.revokeOn(revocationRegistry));

        // Revoked commitment cannot authenticate pending challenge, get new challenges, or join new apps
        assertFalse(appA.verifyChallengeResponse(pendingResponse));
        assertThrows(IllegalStateException.class, () -> appA.createChallenge(reqA.nullifier()));
        RegistrationRequest reqB = wallet.createRegistrationRequest(
                appB.createRegistrationChallenge(), chain);
        assertThrows(MembershipProofException.class, () -> appB.register(reqB));

        wallet.destroy();
        reloaded.destroy();
        attacker.destroy();
    }

    @Test
    void multiIssuerQuorumRequiresDistinctTrustedIssuersAndMitigatesSingleRogueIssuer() {
        CredentialIssuer issuer1 = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        CredentialIssuer issuer2 = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        CredentialIssuer issuer3 = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        CredentialIssuer outsider = new CredentialIssuer(docRegistry, FIXED_CLOCK);

        Map<String, RsaPublicKey> trusted = new LinkedHashMap<>();
        trusted.put("issuer-1", issuer1.getPublicKey());
        trusted.put("issuer-2", issuer2.getPublicKey());
        trusted.put("issuer-3", issuer3.getPublicKey());

        MultiIssuerRegistry quorum = new MultiIssuerRegistry(trusted, 2);
        Blockchain chain = new Blockchain(1, quorum);

        UserWallet botWallet = UserWallet.generate();
        SignedCredential singleRogueCred = issue(issuer1, botDoc, botWallet);

        // Single rogue issuer alone cannot satisfy 2-of-3 quorum
        assertFalse(quorum.verifyQuorum(botWallet.getCommitment(), List.of(singleRogueCred)));
        assertThrows(InvalidCredentialException.class,
                () -> chain.registerCommitmentWithQuorum(botWallet.getCommitment(), List.of(singleRogueCred)));

        // Replaying the same issuer's signature twice does not count as two approvals
        assertEquals(1, quorum.countValidApprovals(
                botWallet.getCommitment(), List.of(singleRogueCred, singleRogueCred)));
        assertThrows(InvalidCredentialException.class,
                () -> chain.registerCommitmentWithQuorum(botWallet.getCommitment(), List.of(singleRogueCred, singleRogueCred)));

        // Outsider signature + 1 trusted issuer does not meet quorum
        SignedCredential outsiderCred = issue(outsider, botDoc, botWallet);
        assertThrows(InvalidCredentialException.class,
                () -> chain.registerCommitmentWithQuorum(botWallet.getCommitment(), List.of(singleRogueCred, outsiderCred)));

        // Single-credential API and raw addCommitment are disabled in quorum mode
        assertThrows(IllegalStateException.class,
                () -> chain.registerCommitment(botWallet.getCommitment(), singleRogueCred));
        assertThrows(IllegalStateException.class,
                () -> chain.addCommitment(botWallet.getCommitment()));

        // Legitimate human obtaining approvals from 2 distinct trusted issuers succeeds
        UserWallet aliceWallet = UserWallet.generate();
        SignedCredential cred1 = issue(issuer1, alice, aliceWallet);
        SignedCredential cred2 = issue(issuer2, alice, aliceWallet);
        chain.registerCommitmentWithQuorum(aliceWallet.getCommitment(), List.of(cred1, cred2));
        chain.mineBlock();

        assertTrue(chain.containsCommitment(aliceWallet.getCommitment()));
        assertEquals(1, chain.totalCommitments());
        assertTrue(chain.validate().valid());

        // Duplicate commitment is still rejected in quorum mode
        assertThrows(DuplicateCommitmentException.class,
                () -> chain.registerCommitmentWithQuorum(aliceWallet.getCommitment(), List.of(cred1, cred2)));

        botWallet.destroy();
        aliceWallet.destroy();
    }

    @Test
    void multiIssuerRegistryEnforcesStrictMajorityQuorum() {
        CredentialIssuer i1 = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        CredentialIssuer i2 = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        CredentialIssuer i3 = new CredentialIssuer(docRegistry, FIXED_CLOCK);
        CredentialIssuer i4 = new CredentialIssuer(docRegistry, FIXED_CLOCK);

        assertThrows(IllegalArgumentException.class, () -> new MultiIssuerRegistry(Map.of(), 1));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiIssuerRegistry(Map.of("i1", i1.getPublicKey()), 0));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiIssuerRegistry(Map.of("i1", i1.getPublicKey()), 2));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiIssuerRegistry(
                        Map.of("i1", i1.getPublicKey(), "i2", i1.getPublicKey()), 2));

        // Non-majority quorums (k <= n/2) are rejected so disjoint quorums cannot double-issue
        assertThrows(IllegalArgumentException.class,
                () -> new MultiIssuerRegistry(
                        Map.of("i1", i1.getPublicKey(), "i2", i2.getPublicKey()), 1));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiIssuerRegistry(
                        Map.of("i1", i1.getPublicKey(), "i2", i2.getPublicKey(), "i3", i3.getPublicKey()), 1));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiIssuerRegistry(
                        Map.of("i1", i1.getPublicKey(), "i2", i2.getPublicKey(),
                                "i3", i3.getPublicKey(), "i4", i4.getPublicKey()), 2));

        // Strict majority quorums succeed
        assertEquals(2, new MultiIssuerRegistry(
                Map.of("i1", i1.getPublicKey(), "i2", i2.getPublicKey()), 2).getRequiredApprovals());
        assertEquals(3, new MultiIssuerRegistry(
                Map.of("i1", i1.getPublicKey(), "i2", i2.getPublicKey(),
                        "i3", i3.getPublicKey(), "i4", i4.getPublicKey()), 3).getRequiredApprovals());
    }
}
