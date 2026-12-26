package com.humanchain.demo;

import com.humanchain.chain.Blockchain;
import com.humanchain.util.Hashing;

import java.io.IOException;

public class Main {
    public static void main(String[] args) throws IOException {
        Blockchain blockchain = new Blockchain(2);
        blockchain.addCommitment(Hashing.sha256Hex("demo-human-1"));
        blockchain.addCommitment(Hashing.sha256Hex("demo-human-2"));
        blockchain.addCommitment(Hashing.sha256Hex("demo-human-3"));
        blockchain.mineBlock();

        ExplorerCLI cli = new ExplorerCLI(blockchain);
        if (args.length > 0 && "--demo".equalsIgnoreCase(args[0])) {
            cli.executeCommand("stats");
            cli.executeCommand("list");
            cli.executeCommand("validate");
            cli.executeCommand("proof " + Hashing.sha256Hex("demo-human-2"));
            cli.executeCommand("benchmark 3");
            cli.executeCommand("demo-issuer");
            cli.executeCommand("demo-wallet");
            cli.executeCommand("demo-app");
            cli.executeCommand("demo-attacks");
            cli.executeCommand("demo-metrics");
            cli.executeCommand("demo-extras");
            return;
        }
        cli.run();
    }
}
