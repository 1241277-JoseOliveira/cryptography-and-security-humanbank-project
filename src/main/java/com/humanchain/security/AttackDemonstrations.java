package com.humanchain.security;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.AuthResponse;
import com.humanchain.app.DuplicateNullifierException;
import com.humanchain.app.HumanChainApp;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Block;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.ChainTamperer;
import com.humanchain.chain.DuplicateCommitmentException;
import com.humanchain.chain.InvalidCredentialException;
import com.humanchain.chain.ProofOfWork;
import com.humanchain.chain.ValidationResult;
import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.DuplicateCredentialException;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.wallet.UserWallet;

import java.math.BigInteger;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Executable security attack demonstrations covering Sybil, replay, chain tampering,
 * forged credentials, malicious issuers, and credential selling.
 * Each method runs the attack against real HumanChain components (except credential selling,
 * which is provided as a documented analysis) and returns a structured {@link AttackReport}.
 */
public final class AttackDemonstrations {

    public static final int DEFAULT_TAMPER_DIFFICULTY = 2;
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Clock FIXED_CLOCK = Clock.fixed(
            Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

    private AttackDemonstrations() {}

    /**
     * Runs all security attack scenarios in order (ATK-01 through ATK-06).
     */
    public static List<AttackReport> runAll() {
        return runAll(DEFAULT_TAMPER_DIFFICULTY);
    }

    public static List<AttackReport> runAll(int tamperDifficulty) {
        return List.of(
                demonstrateSybilAttack(),
                demonstrateReplayAttack(),
                demonstrateChainTamperingAttack(tamperDifficulty),
                demonstrateForgedCredentialAttack(),
                demonstrateMaliciousIssuerAttack(),
                documentCredentialSellingAttack());
    }

    /**
     * ATK-01: Sybil attack using the same document and the same secret across issuer, chain, and app.
     */
    public static AttackReport demonstrateSybilAttack() {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-801", TODAY.plusYears(2));
        registry.registerDocument(alice);

        CredentialIssuer issuer = new CredentialIssuer(registry, FIXED_CLOCK);
        Blockchain chain = new Blockchain(1, issuer.getPublicKey());
        UserWallet wallet = UserWallet.generate();

        // Legitimate first credential, on-chain registration, and app account
        SignedCredential cred = issueForWallet(issuer, alice, wallet);
        wallet.registerOn(chain);
        chain.mineBlock();

        HumanChainApp forum = new HumanChainApp("forum-app", chain, FIXED_CLOCK, 60_000L);
        forum.register(wallet.createRegistrationRequest(forum.createRegistrationChallenge(), chain));

        // Vector 1: same document requests a second credential
        boolean docDuplicateBlocked = false;
        try {
            UserWallet secondWallet = UserWallet.generate();
            issueForWallet(issuer, alice, secondWallet);
            secondWallet.destroy();
        } catch (DuplicateCredentialException e) {
            docDuplicateBlocked = true;
        }

        // Vector 2: same secret/commitment tries to register on-chain a second time
        boolean commitmentDuplicateBlocked = false;
        try {
            chain.registerCommitment(wallet.getCommitment(), cred);
        } catch (DuplicateCommitmentException e) {
            commitmentDuplicateBlocked = true;
        }

        // Vector 3: same secret tries to open a second account in the same app
        boolean nullifierDuplicateBlocked = false;
        try {
            forum.register(wallet.createRegistrationRequest(forum.createRegistrationChallenge(), chain));
        } catch (DuplicateNullifierException e) {
            nullifierDuplicateBlocked = true;
        }

        // Vector 4: attacker bot tries to hijack Alice's public on-chain commitment without her identity key
        boolean hijackBlocked = false;
        UserWallet botWallet = UserWallet.generate();
        try {
            var botChallenge = forum.createRegistrationChallenge();
            var aliceLegitReq = wallet.createRegistrationRequest(botChallenge, chain);
            var botChallenge2 = forum.createRegistrationChallenge();
            var botFakeReq = botWallet.createRegistrationRequest(botChallenge2, chain);
            var hijackedReq = new RegistrationRequest(
                    wallet.getCommitment(),
                    aliceLegitReq.inclusionProof(),
                    botFakeReq.nullifier(),
                    botFakeReq.authPublicKey(),
                    botWallet.getIdentityPublicKey(),
                    botWallet.getRevocationHash(),
                    botChallenge2.nonce(),
                    botFakeReq.ownershipSignature());
            forum.register(hijackedReq);
        } catch (Exception e) {
            hijackBlocked = true;
        } finally {
            botWallet.destroy();
        }

        wallet.destroy();
        boolean allBlocked = docDuplicateBlocked && commitmentDuplicateBlocked
                && nullifierDuplicateBlocked && hijackBlocked;
        return new AttackReport(
                "ATK-01",
                "Sybil & Commitment-Hijacking Attack",
                "Attacker attempts to obtain multiple credentials with the same document, "
                        + "re-register the same commitment on-chain, open two accounts with the same secret, "
                        + "and hijack another user's public commitment without their identity key.",
                allBlocked,
                "issuerDuplicateBlocked=" + docDuplicateBlocked
                        + ", chainDuplicateBlocked=" + commitmentDuplicateBlocked
                        + ", appDuplicateBlocked=" + nullifierDuplicateBlocked
                        + ", commitmentHijackBlocked=" + hijackBlocked,
                "Blocked at every layer: issuer stores SHA-256 of normalized document number, "
                        + "blockchain rejects duplicate commitments and verifies issuer signatures in validate(), "
                        + "and apps require proof of possession via the Ed25519 identity key over a single-use nonce.");
    }

    /**
     * ATK-02: Replay attack reusing a captured authentication response (same app and cross-app).
     */
    public static AttackReport demonstrateReplayAttack() {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-802", TODAY.plusYears(2));
        registry.registerDocument(alice);

        CredentialIssuer issuer = new CredentialIssuer(registry, FIXED_CLOCK);
        Blockchain chain = new Blockchain(1, issuer.getPublicKey());
        UserWallet wallet = UserWallet.generate();

        issueForWallet(issuer, alice, wallet);
        wallet.registerOn(chain);
        chain.mineBlock();

        HumanChainApp forum = new HumanChainApp("forum-app", chain, FIXED_CLOCK, 60_000L);
        HumanChainApp voting = new HumanChainApp("voting-app", chain, FIXED_CLOCK, 60_000L);

        RegistrationRequest forumReq = wallet.createRegistrationRequest(forum.createRegistrationChallenge(), chain);
        RegistrationRequest votingReq = wallet.createRegistrationRequest(voting.createRegistrationChallenge(), chain);
        forum.register(forumReq);
        voting.register(votingReq);

        AuthChallenge challenge = forum.createChallenge(forumReq.nullifier());
        AuthResponse captured = wallet.signChallenge(challenge);

        boolean initialAccepted = forum.verifyChallengeResponse(captured);
        boolean replaySameAppAccepted = forum.verifyChallengeResponse(captured);
        boolean replayCrossAppAccepted = voting.verifyChallengeResponse(captured);

        wallet.destroy();
        boolean blocked = initialAccepted && !replaySameAppAccepted && !replayCrossAppAccepted;
        return new AttackReport(
                "ATK-02",
                "Replay Attack (Reused Auth Response)",
                "Attacker intercepts a legitimate Ed25519 challenge-response and replays it against "
                        + "the same application and against a second application.",
                blocked,
                "initialLoginAccepted=" + initialAccepted
                        + ", replaySameAppAccepted=" + replaySameAppAccepted
                        + ", replayCrossAppAccepted=" + replayCrossAppAccepted,
                "Blocked by single-use 256-bit random nonces removed upon verification, expiration window, "
                        + "and canonical Ed25519 signatures binding domain prefix, appId, nullifier, and nonce.");
    }

    /**
     * ATK-03: Chain tampering attack showing auditor detection and PoW rewrite cost.
     */
    public static AttackReport demonstrateChainTamperingAttack(int difficulty) {
        if (difficulty < 0) {
            throw new IllegalArgumentException("difficulty cannot be negative.");
        }
        Blockchain chain = new Blockchain(difficulty);
        chain.addCommitment("human-commitment-1");
        chain.mineBlock();
        chain.addCommitment("human-commitment-2");
        chain.mineBlock();
        chain.addCommitment("human-commitment-3");
        chain.mineBlock();

        boolean initiallyValid = chain.validate().valid();

        // Phase 1: Modify block #1 content without re-mining
        Block originalBlock1 = chain.getBlock(1);
        Block unminedFake1 = new Block(1, originalBlock1.getTimestamp(),
                chain.getBlock(0).getHash(), List.of("evil-commitment"));
        ChainTamperer.replaceBlockForSimulation(chain, 1, unminedFake1);
        ValidationResult unminedDetection = chain.validate();

        // Phase 2: Re-mine block #1 only (measure PoW cost)
        Block reminedFake1 = new Block(1, originalBlock1.getTimestamp(),
                chain.getBlock(0).getHash(), List.of("evil-commitment"));
        long startSingleNs = System.nanoTime();
        ProofOfWork.mine(reminedFake1, difficulty);
        double singleBlockMs = (System.nanoTime() - startSingleNs) / 1_000_000.0;
        ChainTamperer.replaceBlockForSimulation(chain, 1, reminedFake1);
        ValidationResult brokenLinkDetection = chain.validate();

        // Phase 3: Re-mine the entire tail (blocks #1, #2, #3) to measure full rewrite PoW cost
        Block originalBlock2 = chain.getBlock(2);
        Block originalBlock3 = chain.getBlock(3);
        long totalRewriteNonces = reminedFake1.getNonce();
        long startTailNs = System.nanoTime();

        Block remined2 = new Block(2, originalBlock2.getTimestamp(),
                reminedFake1.getHash(), originalBlock2.getCommitments());
        ProofOfWork.mine(remined2, difficulty);
        totalRewriteNonces += remined2.getNonce();

        Block remined3 = new Block(3, originalBlock3.getTimestamp(),
                remined2.getHash(), originalBlock3.getCommitments());
        ProofOfWork.mine(remined3, difficulty);
        totalRewriteNonces += remined3.getNonce();

        double rewriteTotalMs = singleBlockMs + (System.nanoTime() - startTailNs) / 1_000_000.0;
        ChainTamperer.replaceBlockForSimulation(chain, 2, remined2);
        ChainTamperer.replaceBlockForSimulation(chain, 3, remined3);
        boolean fullRewriteValidLocally = chain.validate().valid();

        boolean blockedWithoutRewrite = initiallyValid
                && !unminedDetection.valid() && unminedDetection.invalidBlockIndex() == 1
                && !brokenLinkDetection.valid() && brokenLinkDetection.invalidBlockIndex() == 2;

        String outcome = String.format(Locale.ROOT,
                "initialValid=%s, unminedEditDetectedAt=#%d, singleRemineDetectedAt=#%d, "
                        + "difficulty=%d, singleBlockPow=(%d nonces, %.2f ms), "
                        + "fullRewritePow=(%d nonces, %.2f ms), offlineFullRewriteValid=%s",
                initiallyValid,
                unminedDetection.invalidBlockIndex(),
                brokenLinkDetection.invalidBlockIndex(),
                difficulty,
                reminedFake1.getNonce(),
                singleBlockMs,
                totalRewriteNonces,
                rewriteTotalMs,
                fullRewriteValidLocally);

        return new AttackReport(
                "ATK-03",
                "Chain Tampering Attack (Historical Block Rewrite)",
                "Attacker alters a past block (#1), then tries re-mining only block #1, "
                        + "and finally re-mines all subsequent blocks (#1..#3) to measure Proof of Work cost.",
                blockedWithoutRewrite,
                outcome,
                "Any unmined edit fails immediately at block #1, and re-mining only block #1 breaks "
                        + "previousHash at block #2. Rewriting history requires redoing PoW for every "
                        + "subsequent block. Honest limitation: in an isolated single-node simulation, an "
                        + "attacker who pays the full PoW cost can produce a locally valid fork — preventing "
                        + "that in production requires distributed consensus and external checkpoints.");
    }

    /**
     * ATK-04: Forged, untrusted, or reused credential attack.
     */
    public static AttackReport demonstrateForgedCredentialAttack() {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-803", TODAY.plusYears(2));
        SimulatedDocument bob = new SimulatedDocument("Bob Fictional", "PT-SIM-804", TODAY.plusYears(2));
        registry.registerDocument(alice);
        registry.registerDocument(bob);

        CredentialIssuer trustedIssuer = new CredentialIssuer(registry, FIXED_CLOCK);
        CredentialIssuer rogueIssuer = new CredentialIssuer(registry, FIXED_CLOCK);
        Blockchain chain = new Blockchain(1, trustedIssuer.getPublicKey());

        UserWallet aliceWallet = UserWallet.generate();
        UserWallet attackerWallet = UserWallet.generate();
        SignedCredential aliceCred = issueForWallet(trustedIssuer, alice, aliceWallet);

        // Vector 1: Forged/tampered signature
        boolean forgedSigBlocked = false;
        try {
            SignedCredential forged = new SignedCredential(
                    attackerWallet.getCommitment(),
                    aliceCred.signature().add(BigInteger.ONE));
            chain.registerCommitment(attackerWallet.getCommitment(), forged);
        } catch (InvalidCredentialException e) {
            forgedSigBlocked = true;
        }

        // Vector 2: Credential issued by an untrusted issuer
        boolean untrustedIssuerBlocked = false;
        try {
            SignedCredential rogueCred = issueForWallet(rogueIssuer, bob, attackerWallet);
            chain.registerCommitment(attackerWallet.getCommitment(), rogueCred);
        } catch (InvalidCredentialException e) {
            untrustedIssuerBlocked = true;
        }

        // Vector 3: Valid credential from Alice reused to register attacker's commitment
        boolean reusedCredentialBlocked = false;
        try {
            chain.registerCommitment(attackerWallet.getCommitment(), aliceCred);
        } catch (InvalidCredentialException e) {
            reusedCredentialBlocked = true;
        }

        aliceWallet.destroy();
        attackerWallet.destroy();
        boolean allBlocked = forgedSigBlocked && untrustedIssuerBlocked && reusedCredentialBlocked;
        return new AttackReport(
                "ATK-04",
                "Forged / Reused Credential Attack",
                "Attacker tries to register a commitment using a tampered RSA signature, a signature "
                        + "from an untrusted issuer, or a valid credential belonging to another commitment.",
                allBlocked,
                "forgedSigBlocked=" + forgedSigBlocked
                        + ", untrustedIssuerBlocked=" + untrustedIssuerBlocked
                        + ", reusedCredentialBlocked=" + reusedCredentialBlocked,
                "Blocked at credential verification and registration: the blockchain verifies the RSA "
                        + "signature against the configured trusted issuer public key and enforces "
                        + "constant-time binding between the submitted commitment and credential.payload().");
    }

    /**
     * ATK-05: Malicious issuer analysis & demonstration (can mint bots, cannot link humans).
     */
    public static AttackReport demonstrateMaliciousIssuerAttack() {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-805", TODAY.plusYears(2));
        SimulatedDocument bob = new SimulatedDocument("Bob Fictional", "PT-SIM-806", TODAY.plusYears(2));
        SimulatedDocument fakeBotDoc = new SimulatedDocument("Bot Fictional", "PT-BOT-001", TODAY.plusYears(2));
        registry.registerDocument(alice);
        registry.registerDocument(bob);
        registry.registerDocument(fakeBotDoc);

        CredentialIssuer dishonestIssuer = new CredentialIssuer(registry, FIXED_CLOCK);
        Blockchain chain = new Blockchain(1, dishonestIssuer.getPublicKey());

        List<BigInteger> seenBlindSigs = new ArrayList<>();
        List<SignedCredential> issuedUnblinded = new ArrayList<>();

        // Honest users receive blind signatures
        UserWallet aliceWallet = UserWallet.generate();
        UserWallet bobWallet = UserWallet.generate();
        for (var pair : List.of(
                new UserDocPair(alice, aliceWallet),
                new UserDocPair(bob, bobWallet))) {
            RsaBlindSignature.BlindedRequest req = pair.wallet().createBlindedRequest(dishonestIssuer.getPublicKey());
            BigInteger blindSig = dishonestIssuer.issueBlindCredential(pair.doc(), req.blindedMessage());
            SignedCredential unblinded = pair.wallet().receiveBlindSignature(
                    blindSig, req, dishonestIssuer.getPublicKey());
            seenBlindSigs.add(blindSig);
            issuedUnblinded.add(unblinded);
            pair.wallet().registerOn(chain);
        }

        // What a malicious issuer CAN do: mint a valid credential for a fake bot identity
        UserWallet botWallet = UserWallet.generate();
        issueForWallet(dishonestIssuer, fakeBotDoc, botWallet);
        botWallet.registerOn(chain);
        chain.mineBlock();
        boolean botAcceptedOnChain = chain.containsCommitment(botWallet.getCommitment());

        // What a malicious issuer CANNOT do: match any recorded blind signature to an unblinded credential
        boolean anyBlindSigLinked = false;
        for (SignedCredential cred : issuedUnblinded) {
            BigInteger expectedHash = RsaBlindSignature.hashCredential(
                    cred.payload(), dishonestIssuer.getPublicKey().modulus());
            for (BigInteger blindSig : seenBlindSigs) {
                BigInteger recovered = blindSig.modPow(
                        dishonestIssuer.getPublicKey().publicExponent(),
                        dishonestIssuer.getPublicKey().modulus());
                if (expectedHash.equals(recovered)) {
                    anyBlindSigLinked = true;
                }
            }
        }

        aliceWallet.destroy();
        bobWallet.destroy();
        botWallet.destroy();
        return new AttackReport(
                "ATK-05",
                "Malicious Issuer Attack",
                "Dishonest issuer injects a fabricated bot document to mint a bot credential, "
                        + "and also attempts to link previously observed blind signatures to on-chain credentials.",
                false,
                "botCredentialAcceptedOnChain=" + botAcceptedOnChain
                        + ", issuerLinkedBlindSigToCredential=" + anyBlindSigLinked
                        + ", totalHumansReportedOnChain=" + chain.totalCommitments(),
                "Partial protection: RSA blind signing PREVENTS the issuer from linking credentials to "
                        + "people, but the single-issuer architecture DOES NOT prevent a dishonest issuer "
                        + "from fabricating bot credentials (the chain trusts its signature). Mitigations: "
                        + "multi-issuer quorum/federation (MultiIssuerRegistry), auditable issuance limits, "
                        + "and public transparency logs of issued-credential counts.");
    }

    /**
     * ATK-06: Documented analysis of credential selling / delegation.
     */
    public static AttackReport documentCredentialSellingAttack() {
        return new AttackReport(
                "ATK-06",
                "Credential Selling / Delegation (Documented Analysis)",
                "A verified human voluntarily sells their 256-bit secret (or rents signing access "
                        + "via a proxy) to a bot operator, transferring their proof-of-personhood identity.",
                false,
                "DOCUMENTED (not cryptographically preventable by HumanChain alone).",
                "No cryptographic protocol can stop a willing human from sharing a secret they legitimately "
                        + "own or acting as a signing oracle for a bot. Hardware-bound keys (TPM/Secure Enclave) "
                        + "and biometric re-verification raise the cost of resale but cannot prevent delegated "
                        + "access, and stronger device binding risks weakening privacy and accessibility. "
                        + "Mitigations focus on anonymous revocation, rate-limiting, and economic "
                        + "disincentives documented in docs/THREAT_ANALYSIS.md.");
    }

    private static SignedCredential issueForWallet(
            CredentialIssuer issuer, SimulatedDocument doc, UserWallet wallet) {
        RsaBlindSignature.BlindedRequest req = wallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(doc, req.blindedMessage());
        return wallet.receiveBlindSignature(blindSig, req, issuer.getPublicKey());
    }

    private record UserDocPair(SimulatedDocument doc, UserWallet wallet) {}
}
