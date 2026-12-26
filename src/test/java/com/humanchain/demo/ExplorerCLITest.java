package com.humanchain.demo;

import com.humanchain.chain.Blockchain;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertTrue;

class ExplorerCLITest {

    @Test
    void explorerSupportsListingStatsValidationProofAndBenchmark() throws Exception {
        Blockchain chain = new Blockchain(1);
        String script = String.join("\n",
                "add alice-commitment",
                "mine",
                "list",
                "stats",
                "validate",
                "proof alice-commitment",
                "benchmark 2",
                "demo-issuer",
                "demo-wallet",
                "demo-app",
                "demo-attacks",
                "demo-metrics 100",
                "demo-extras",
                "exit") + "\n";

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ExplorerCLI cli = new ExplorerCLI(
                chain,
                new BufferedReader(new StringReader(script)),
                new PrintStream(baos, true, StandardCharsets.UTF_8));
        cli.run();

        String output = baos.toString(StandardCharsets.UTF_8);
        assertTrue(output.contains("Block #0"));
        assertTrue(output.contains("Block #1"));
        assertTrue(output.contains("Registered humans:   1"));
        assertTrue(output.contains("VALID: Valid Chain"));
        assertTrue(output.contains("Verified solely with Merkle root: true"));
        assertTrue(output.contains("difficulty=2"));
        assertTrue(output.contains("Ana credential verified by application:   true"));
        assertTrue(output.contains("Encrypted wallet saved & restored (commitment matches): true"));
        assertTrue(output.contains("Ed25519 challenge-response accepted: true"));
        assertTrue(output.contains("Replayed response rejected:          true"));
        assertTrue(output.contains("[ATK-01] Sybil & Commitment-Hijacking Attack"));
        assertTrue(output.contains("[ATK-02] Replay Attack"));
        assertTrue(output.contains("[ATK-03] Chain Tampering Attack"));
        assertTrue(output.contains("[ATK-04] Forged / Reused Credential Attack"));
        assertTrue(output.contains("[ATK-05] Malicious Issuer Attack"));
        assertTrue(output.contains("[ATK-06] Credential Selling"));
        assertTrue(output.contains("Scalability Metrics (PoW difficulty="));
        assertTrue(output.contains("Anonymous revocation succeeded:                true"));
        assertTrue(output.contains("Two distinct issuers accepted:                 true"));
    }
}

