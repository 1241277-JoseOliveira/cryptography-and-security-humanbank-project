package com.humanchain.demo;

import com.humanchain.chain.Blockchain;
import com.humanchain.util.Hashing;

import java.io.IOException;
import com.humanchain.web.HumanChainWeb;

public class Main {
    public static void main(String[] args) throws IOException {
        if (args.length > 0 && "--ui".equalsIgnoreCase(args[0])) {
            HumanChainWeb.launch();
            return;
        }
        if (args.length > 0 && "--demo".equalsIgnoreCase(args[0])) {
            Blockchain demoChain = new Blockchain(2);
            demoChain.addCommitment(Hashing.sha256Hex("demo-human-1"));
            demoChain.addCommitment(Hashing.sha256Hex("demo-human-2"));
            demoChain.addCommitment(Hashing.sha256Hex("demo-human-3"));
            demoChain.mineBlock();
            ExplorerCLI cli = new ExplorerCLI(demoChain);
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
        new ExplorerCLI(new Blockchain(2)).run();
    }
}
