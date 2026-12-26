package com.humanchain.demo;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.AuthResponse;
import com.humanchain.app.DuplicateNullifierException;
import com.humanchain.app.HumanChainApp;
import com.humanchain.app.MembershipProofException;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Block;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.DuplicateCommitmentException;
import com.humanchain.chain.InvalidCredentialException;
import com.humanchain.chain.MerkleInclusionProof;
import com.humanchain.chain.MerkleStep;
import com.humanchain.chain.MerkleTree;
import com.humanchain.chain.ProofOfWork;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.chain.ValidationResult;
import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.CredentialVerifier;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.DuplicateCredentialException;
import com.humanchain.issuer.MultiIssuerRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.RsaPublicKey;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.metrics.PerformanceMetrics;
import com.humanchain.security.AttackDemonstrations;
import com.humanchain.security.AttackReport;
import com.humanchain.wallet.UserWallet;
import com.humanchain.wallet.WalletStorageException;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Interactive command-line explorer for auditing the HumanChain blockchain,
 * generating and verifying Merkle inclusion proofs, benchmarking Proof of Work,
 * and running end-to-end demonstrations of issuance, wallet security, application
 * authentication, security attacks, scalability metrics, and advanced extensions.
 */
public class ExplorerCLI {

    private final Blockchain blockchain;
    private final BufferedReader in;
    private final PrintStream out;

    public ExplorerCLI(Blockchain blockchain) {
        this(blockchain, new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)), System.out);
    }

    public ExplorerCLI(Blockchain blockchain, BufferedReader in, PrintStream out) {
        this.blockchain = Objects.requireNonNull(blockchain, "blockchain");
        this.in = Objects.requireNonNull(in, "in");
        this.out = Objects.requireNonNull(out, "out");
    }

    public void run() throws IOException {
        out.println("=== HumanChain Explorer CLI ===");
        printHelp();
        while (true) {
            out.print("humanchain> ");
            String line = in.readLine();
            if (line == null) {
                break;
            }
            if (!executeCommand(line)) {
                break;
            }
        }
    }

    /**
     * Executes a single CLI command line. Returns {@code false} if the user requested exit.
     */
    public boolean executeCommand(String rawLine) {
        String trimmed = rawLine == null ? "" : rawLine.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        String[] parts = trimmed.split("\\s+", 2);
        String cmd = parts[0].toLowerCase(Locale.ROOT);
        String arg = parts.length > 1 ? parts[1].trim() : "";

        switch (cmd) {
            case "help", "?" -> printHelp();
            case "list", "blocks" -> printBlocks();
            case "block" -> printBlockDetail(arg);
            case "stats" -> printStats();
            case "validate" -> printValidation();
            case "add" -> addCommitment(arg);
            case "mine" -> mineBlock();
            case "proof" -> printInclusionProof(arg);
            case "benchmark" -> runBenchmark(arg);
            case "demo-issuer" -> runIssuerDemo();
            case "demo-wallet" -> runWalletDemo();
            case "demo-app" -> runAppDemo();
            case "demo-attacks" -> runAttacksDemo();
            case "demo-metrics" -> runMetricsDemo(arg);
            case "demo-extras" -> runExtrasDemo();
            case "exit", "quit" -> {
                out.println("Exiting ExplorerCLI.");
                return false;
            }
            default -> out.println("Unknown command '" + cmd + "'. Type 'help' for commands.");
        }
        return true;
    }

    private void printHelp() {
        out.println("""
                Commands:
                  list               - List all blocks in the chain
                  block <index>      - Inspect full details of a block
                  stats              - Show chain height, difficulty, and registered humans
                  validate           - Run full blockchain integrity validation
                  add <commitment>   - Queue a commitment into pending list
                  mine               - Mine a new block with pending commitments
                  proof <commitment> - Generate & verify Merkle inclusion proof
                  benchmark [max]    - Measure average PoW mining time (default max=4)
                  demo-issuer        - Run blind credential issuance demonstration
                  demo-wallet        - Run wallet, registration & encrypted storage demo
                  demo-app           - Run nullifier, Merkle proof & Ed25519 auth demo
                  demo-attacks       - Run security attack demonstrations (ATK-01..ATK-06)
                  demo-metrics [max] - Run scalability metrics for 10..10000 humans
                  demo-extras        - Run anonymous revocation & multi-issuer quorum demo
                  help               - Show this menu
                  exit               - Quit""");
    }

    private void printBlocks() {
        for (Block block : blockchain.getBlocks()) {
            out.println(block);
        }
    }

    private void printBlockDetail(String arg) {
        if (arg.isEmpty()) {
            out.println("Usage: block <index>");
            return;
        }
        try {
            int idx = Integer.parseInt(arg);
            if (idx < 0 || idx >= blockchain.height()) {
                out.println("Block index out of range (0.." + (blockchain.height() - 1) + ").");
                return;
            }
            Block b = blockchain.getBlock(idx);
            out.println("Block #" + b.getIndex());
            out.println("  timestamp:    " + b.getTimestamp());
            out.println("  previousHash: " + b.getPreviousHash());
            out.println("  merkleRoot:   " + b.getMerkleRoot());
            out.println("  nonce:        " + b.getNonce());
            out.println("  hash:         " + b.getHash());
            out.println("  commitments (" + b.getCommitments().size() + "): " + b.getCommitments());
        } catch (NumberFormatException e) {
            out.println("Invalid block index: " + arg);
        }
    }

    private void printStats() {
        ValidationResult res = blockchain.validate();
        out.println("Chain height:        " + blockchain.height());
        out.println("PoW difficulty:      " + blockchain.getDifficulty());
        out.println("Registered humans:   " + blockchain.totalCommitments());
        out.println("Pending commitments: " + blockchain.pendingCount());
        out.println("Chain valid:         " + res.valid());
    }

    private void printValidation() {
        ValidationResult res = blockchain.validate();
        if (res.valid()) {
            out.println("VALID: " + res.reason());
        } else {
            out.println("INVALID at block #" + res.invalidBlockIndex() + ": " + res.reason());
        }
    }

    private void addCommitment(String commitment) {
        if (commitment.isEmpty()) {
            out.println("Usage: add <commitment>");
            return;
        }
        try {
            blockchain.addCommitment(commitment);
            out.println("Queued commitment. Pending count: " + blockchain.pendingCount());
        } catch (DuplicateCommitmentException | IllegalStateException | IllegalArgumentException e) {
            out.println("Rejected: " + e.getMessage());
        }
    }

    private void mineBlock() {
        if (blockchain.pendingCount() == 0) {
            out.println("No pending commitments to mine. Use 'add <commitment>' first.");
            return;
        }
        long start = System.nanoTime();
        Block mined = blockchain.mineBlock();
        double elapsedMs = (System.nanoTime() - start) / 1_000_000.0;
        out.printf(Locale.ROOT, "Mined %s in %.2f ms%n", mined, elapsedMs);
    }

    private void printInclusionProof(String commitment) {
        if (commitment.isEmpty()) {
            out.println("Usage: proof <commitment>");
            return;
        }
        Optional<MerkleInclusionProof> opt = blockchain.generateInclusionProof(commitment);
        if (opt.isEmpty()) {
            out.println("Commitment not found in the blockchain.");
            return;
        }
        MerkleInclusionProof proof = opt.get();
        boolean verified = MerkleTree.verifyProof(commitment, proof.steps(), proof.merkleRoot());
        out.println("Found in Block #" + proof.blockIndex());
        out.println("Merkle root: " + proof.merkleRoot());
        out.println("Proof steps (" + proof.steps().size() + "):");
        for (int i = 0; i < proof.steps().size(); i++) {
            MerkleStep step = proof.steps().get(i);
            out.println("  [" + i + "] " + step.siblingDirection() + " " + step.siblingHash());
        }
        out.println("Verified solely with Merkle root: " + verified);
    }

    private void runBenchmark(String arg) {
        int maxDiff = 4;
        if (!arg.isEmpty()) {
            try {
                maxDiff = Integer.parseInt(arg);
                if (maxDiff < 1 || maxDiff > 6) {
                    out.println("Choose max difficulty between 1 and 6.");
                    return;
                }
            } catch (NumberFormatException e) {
                out.println("Invalid difficulty: " + arg);
                return;
            }
        }
        out.println("Running PoW benchmark (difficulties 1.." + maxDiff + ", 3 samples each)...");
        List<ProofOfWork.MiningBenchmarkResult> results = ProofOfWork.benchmark(1, maxDiff, 3);
        for (ProofOfWork.MiningBenchmarkResult r : results) {
            out.printf(Locale.ROOT,
                    "  difficulty=%d | avg_time=%.3f ms | avg_nonces=%.1f%n",
                    r.difficulty(), r.averageMillis(), r.averageNonces());
        }
    }

    private void runIssuerDemo() {
        out.println("--- Credential Issuance Demo (Fictional Documents & Blind RSA) ---");
        DocumentRegistry registry = DocumentRegistry.createSampleRegistry();
        CredentialIssuer issuer = new CredentialIssuer(registry);

        SimulatedDocument ana = registry.findByNumber("PT-SIM-0001").orElseThrow();
        SimulatedDocument bruno = registry.findByNumber("PT-SIM-0002").orElseThrow();

        String credA = "cred-ana-secret-token-A";
        String credB = "cred-bruno-secret-token-B";

        RsaBlindSignature.BlindedRequest reqA = RsaBlindSignature.blind(credA, issuer.getPublicKey());
        RsaBlindSignature.BlindedRequest reqB = RsaBlindSignature.blind(credB, issuer.getPublicKey());

        BigInteger blindSigA = issuer.issueBlindCredential(ana, reqA.blindedMessage());
        BigInteger blindSigB = issuer.issueBlindCredential(bruno, reqB.blindedMessage());

        SignedCredential signedA = RsaBlindSignature.unblind(credA, blindSigA, reqA.blindingFactor(), issuer.getPublicKey());
        SignedCredential signedB = RsaBlindSignature.unblind(credB, blindSigB, reqB.blindingFactor(), issuer.getPublicKey());

        out.println("1) Ana credential verified by application:   " + CredentialVerifier.verify(signedA, issuer.getPublicKey()));
        out.println("2) Bruno credential verified by application: " + CredentialVerifier.verify(signedB, issuer.getPublicKey()));

        try {
            RsaBlindSignature.BlindedRequest dupReq = RsaBlindSignature.blind("cred-ana-2", issuer.getPublicKey());
            issuer.issueBlindCredential(ana, dupReq.blindedMessage());
        } catch (DuplicateCredentialException e) {
            out.println("3) Duplicate request blocked: " + e.getMessage());
        }

        CredentialIssuer rogueIssuer = new CredentialIssuer(registry);
        out.println("4) Credential rejected under different issuer key: "
                + !CredentialVerifier.verify(signedA, rogueIssuer.getPublicKey()));
        out.println("5) Issued document hashes stored (no PII): " + issuer.issuedCount());
        out.println("   Note: blind signatures (" + blindSigA.toString(16).substring(0, 12)
                + "...) do not match unblinded (" + signedA.signatureHex().substring(0, 12) + "...).");
    }

    private void runWalletDemo() {
        out.println("--- Wallet, Credential-Gated Registration & Encrypted Storage Demo ---");
        DocumentRegistry registry = DocumentRegistry.createSampleRegistry();
        CredentialIssuer issuer = new CredentialIssuer(registry);
        Blockchain gatedChain = new Blockchain(1, issuer.getPublicKey());

        SimulatedDocument ana = registry.findByNumber("PT-SIM-0001").orElseThrow();
        UserWallet wallet = UserWallet.generate();
        RsaBlindSignature.BlindedRequest req = wallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(ana, req.blindedMessage());
        SignedCredential cred = wallet.receiveBlindSignature(blindSig, req, issuer.getPublicKey());

        wallet.registerOn(gatedChain);
        Block mined = gatedChain.mineBlock();
        out.println("1) Commitment registered & mined in Block #" + mined.getIndex()
                + ": " + wallet.getCommitment().substring(0, 16) + "...");

        try {
            wallet.registerOn(gatedChain);
        } catch (DuplicateCommitmentException e) {
            out.println("2) Duplicate commitment blocked: " + e.getMessage());
        }

        UserWallet forgedWallet = UserWallet.generate();
        try {
            gatedChain.registerCommitment(forgedWallet.getCommitment(), cred);
        } catch (InvalidCredentialException e) {
            out.println("3) Mismatched credential blocked: " + e.getMessage());
        }

        Path tempFile = null;
        char[] pass = "demo-wallet-pass!".toCharArray();
        char[] wrongPass = "wrong-pass!".toCharArray();
        try {
            tempFile = Files.createTempFile("humanchain-demo-", ".wallet");
            wallet.saveEncrypted(tempFile, pass);
            UserWallet reloaded = UserWallet.loadEncrypted(tempFile, pass);
            out.println("4) Encrypted wallet saved & restored (commitment matches): "
                    + wallet.getCommitment().equals(reloaded.getCommitment()));
            try {
                UserWallet.loadEncrypted(tempFile, wrongPass);
            } catch (WalletStorageException e) {
                out.println("5) Wrong password rejected: " + e.getMessage());
            }
            reloaded.destroy();
        } catch (IOException e) {
            out.println("Wallet demo I/O error: " + e.getMessage());
        } finally {
            Arrays.fill(pass, '\0');
            Arrays.fill(wrongPass, '\0');
            wallet.destroy();
            forgedWallet.destroy();
            if (tempFile != null) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (IOException ignored) {
                }
            }
        }
    }

    private void runAppDemo() {
        out.println("--- Application Usage Demo (Nullifiers, Merkle Proof & Ed25519 Auth) ---");
        DocumentRegistry registry = DocumentRegistry.createSampleRegistry();
        CredentialIssuer issuer = new CredentialIssuer(registry);
        Blockchain gatedChain = new Blockchain(1, issuer.getPublicKey());

        SimulatedDocument ana = registry.findByNumber("PT-SIM-0001").orElseThrow();
        UserWallet anaWallet = UserWallet.generate();
        RsaBlindSignature.BlindedRequest req = anaWallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(ana, req.blindedMessage());
        anaWallet.receiveBlindSignature(blindSig, req, issuer.getPublicKey());
        anaWallet.registerOn(gatedChain);
        gatedChain.mineBlock();

        HumanChainApp forumApp = new HumanChainApp("forum-app", gatedChain);
        HumanChainApp votingApp = new HumanChainApp("voting-app", gatedChain);

        RegistrationRequest forumReq = anaWallet.createRegistrationRequest(
                forumApp.createRegistrationChallenge(), gatedChain);
        RegistrationRequest votingReq = anaWallet.createRegistrationRequest(
                votingApp.createRegistrationChallenge(), gatedChain);

        forumApp.register(forumReq);
        votingApp.register(votingReq);
        out.println("1) Unlinkable nullifiers across apps: "
                + !forumReq.nullifier().equals(votingReq.nullifier()));
        out.println("   forum=" + forumReq.nullifier().substring(0, 12)
                + "... | voting=" + votingReq.nullifier().substring(0, 12) + "...");

        try {
            forumApp.register(anaWallet.createRegistrationRequest(
                    forumApp.createRegistrationChallenge(), gatedChain));
        } catch (DuplicateNullifierException e) {
            out.println("2) Duplicate app registration blocked: " + e.getMessage());
        }

        AuthChallenge challenge = forumApp.createChallenge(forumReq.nullifier());
        AuthResponse response = anaWallet.signChallenge(challenge);
        out.println("3) Ed25519 challenge-response accepted: " + forumApp.verifyChallengeResponse(response));
        out.println("4) Replayed response rejected:          " + !forumApp.verifyChallengeResponse(response));

        UserWallet ghost = UserWallet.generate();
        try {
            ghost.createRegistrationRequest(forumApp.createRegistrationChallenge(), gatedChain);
        } catch (MembershipProofException e) {
            out.println("5) Unregistered human blocked: " + e.getMessage());
        } finally {
            anaWallet.destroy();
            ghost.destroy();
        }
    }

    private void runAttacksDemo() {
        out.println("--- Security Attack Demonstrations (ATK-01..ATK-06) ---");
        for (AttackReport report : AttackDemonstrations.runAll()) {
            out.println(report.format());
            out.println();
        }
        out.println("Full threat analysis table: docs/THREAT_ANALYSIS.md");
    }

    private void runMetricsDemo(String arg) {
        int maxScale = 10_000;
        if (!arg.isEmpty()) {
            try {
                maxScale = Integer.parseInt(arg);
                if (maxScale < 10) {
                    out.println("Choose max scale >= 10 (e.g. 100, 1000, 10000).");
                    return;
                }
            } catch (NumberFormatException e) {
                out.println("Invalid max scale: " + arg);
                return;
            }
        }
        int finalMax = maxScale;
        List<Integer> scales = PerformanceMetrics.DEFAULT_SCALES.stream()
                .filter(s -> s <= finalMax)
                .toList();
        out.println("--- Scalability Metrics (PoW difficulty="
                + PerformanceMetrics.DEFAULT_DIFFICULTY + ") ---");
        List<PerformanceMetrics.ScaleMetric> metrics = PerformanceMetrics.measure(
                scales, PerformanceMetrics.DEFAULT_DIFFICULTY);
        out.print(PerformanceMetrics.formatMarkdownTable(metrics));
        out.println("Full critical analysis & state of the art: docs/CRITICAL_ANALYSIS.md");
    }

    private void runExtrasDemo() {
        out.println("--- Advanced Features Demo (Anonymous Revocation & Multi-Issuer Quorum) ---");
        DocumentRegistry registry = DocumentRegistry.createSampleRegistry();
        SimulatedDocument ana = registry.findByNumber("PT-SIM-0001").orElseThrow();

        // Anonymous revocation
        CredentialIssuer singleIssuer = new CredentialIssuer(registry);
        Blockchain singleChain = new Blockchain(1, singleIssuer.getPublicKey());
        RevocationRegistry revocations = new RevocationRegistry();

        UserWallet wallet = UserWallet.generate();
        RsaBlindSignature.BlindedRequest req = wallet.createBlindedRequest(singleIssuer.getPublicKey());
        BigInteger blindSig = singleIssuer.issueBlindCredential(ana, req.blindedMessage());
        wallet.receiveBlindSignature(blindSig, req, singleIssuer.getPublicKey());
        wallet.registerOn(singleChain);
        singleChain.mineBlock();

        boolean revoked = wallet.revokeOn(revocations);
        HumanChainApp app = new HumanChainApp(
                "forum-app", singleChain, java.time.Clock.systemUTC(), 60_000L, revocations);
        boolean blockedAfterRevoke = false;
        try {
            app.register(wallet.createRegistrationRequest(app.createRegistrationChallenge(), singleChain));
        } catch (MembershipProofException e) {
            blockedAfterRevoke = true;
        }
        out.println("1) Anonymous revocation succeeded:                " + revoked);
        out.println("2) Revoked credential blocked by app:             " + blockedAfterRevoke);

        // 2-of-3 multi-issuer quorum
        CredentialIssuer i1 = new CredentialIssuer(registry);
        CredentialIssuer i2 = new CredentialIssuer(registry);
        CredentialIssuer i3 = new CredentialIssuer(registry);
        Map<String, RsaPublicKey> trusted = new LinkedHashMap<>();
        trusted.put("issuer-1", i1.getPublicKey());
        trusted.put("issuer-2", i2.getPublicKey());
        trusted.put("issuer-3", i3.getPublicKey());
        MultiIssuerRegistry quorum = new MultiIssuerRegistry(trusted, 2);
        Blockchain quorumChain = new Blockchain(1, quorum);

        UserWallet qWallet = UserWallet.generate();
        RsaBlindSignature.BlindedRequest r1 = qWallet.createBlindedRequest(i1.getPublicKey());
        SignedCredential c1 = RsaBlindSignature.unblind(qWallet.getCommitment(),
                i1.issueBlindCredential(ana, r1.blindedMessage()), r1.blindingFactor(), i1.getPublicKey());
        RsaBlindSignature.BlindedRequest r2 = qWallet.createBlindedRequest(i2.getPublicKey());
        SignedCredential c2 = RsaBlindSignature.unblind(qWallet.getCommitment(),
                i2.issueBlindCredential(ana, r2.blindedMessage()), r2.blindingFactor(), i2.getPublicKey());

        boolean singleRejected = false;
        try {
            quorumChain.registerCommitmentWithQuorum(qWallet.getCommitment(), List.of(c1));
        } catch (InvalidCredentialException e) {
            singleRejected = true;
        }
        quorumChain.registerCommitmentWithQuorum(qWallet.getCommitment(), List.of(c1, c2));
        quorumChain.mineBlock();

        out.println("3) Single issuer rejected in 2-of-3 quorum:       " + singleRejected);
        out.println("4) Two distinct issuers accepted:                 "
                + quorumChain.containsCommitment(qWallet.getCommitment()));
        out.println("Full advanced topics docs (ZK & Post-Quantum): docs/ADVANCED_TOPICS.md");

        wallet.destroy();
        qWallet.destroy();
    }
}
