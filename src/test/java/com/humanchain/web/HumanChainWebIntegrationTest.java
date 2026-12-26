package com.humanchain.web;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.ConnectException;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** End-to-end checks for the local web UI in an isolated child process. */
class HumanChainWebIntegrationTest {
    @TempDir Path temp;

    @Test void restartRestoresTheSameCompleteChainSnapshot() throws Exception {
        try (Ui ui = Ui.start(temp.resolve("restart"))) {
            ui.createWallet();
            ui.issueAndRegister();
            byte[] before = Files.readAllBytes(ui.data.resolve("chain.snapshot"));
            assertTrue(ui.get("registry", "/").contains("Block #1"));
            ui.stop();
            ui.startAgain();
            assertArrayEquals(before, Files.readAllBytes(ui.data.resolve("chain.snapshot")));
            assertTrue(ui.get("registry", "/").contains("VALID"));
            assertTrue(ui.get("registry", "/").contains("Block #1"));
        }
    }

    @Test void resetClearsDiskAndInMemoryStateImmediately() throws Exception {
        try (Ui ui = Ui.start(temp.resolve("reset"))) {
            ui.createWallet();
            ui.issueAndRegister();
            String reset = ui.post("wallet", "/", Map.of("action", "reset", "confirmReset", "yes"), ui.origin("wallet"));
            assertTrue(reset.contains("in-memory state have been reset"), reset);
            assertTrue(ui.get("registry", "/").contains("Block #0"));
            ui.createWallet();
            String issued = ui.post("wallet", "/", Map.of("action", "issue", "document", "PT-SIM-0001"), null);
            assertTrue(issued.contains("Credential issued"), issued);
        }
    }

    @Test void votingRejectsASecondVoteAndShowsNamedOptionCounts() throws Exception {
        try (Ui ui = Ui.start(temp.resolve("voting"))) {
            ui.createWallet();
            ui.issueAndRegister();
            String review = ui.get("wallet", "/?app=voting");
            assertTrue(review.contains("Approve and sign in"));
            ui.post("wallet", "/", Map.of("action", "consent", "app", "voting"), ui.origin("wallet"));
            String first = ui.post("voting", "/", Map.of("action", "vote", "choice", "Option A"), ui.origin("voting"));
            assertTrue(first.contains("Vote recorded"), first);
            String second = ui.post("voting", "/", Map.of("action", "vote", "choice", "Option B"), ui.origin("voting"));
            assertTrue(second.contains("already voted"), second);
            String poll = ui.get("voting", "/");
            assertTrue(poll.contains("Hardware security: 1 votes"), poll);
            assertTrue(poll.contains("Zero-knowledge proofs: 0 votes"), poll);
        }
    }

    @Test void tamperedEntryFileIsReportedAndMissingSnapshotRefusesStartup() throws Exception {
        Path data = temp.resolve("tamper");
        try (Ui ui = Ui.start(data)) {
            ui.createWallet();
            ui.issueAndRegister();
            Path entries = data.resolve("chain.entries");
            List<String> rows = new ArrayList<>(Files.readAllLines(entries));
            assertFalse(rows.isEmpty(), "Expected a registered chain entry");
            rows.remove(rows.size() - 1);
            Files.write(entries, rows, StandardCharsets.UTF_8);
            assertTrue(ui.get("registry", "/").contains("INVALID"));
            ui.stop();
            Files.delete(data.resolve("chain.snapshot"));
            Files.deleteIfExists(data.resolve("chain.format"));
            Process refused = ui.startProcess();
            assertTrue(refused.waitFor(10, java.util.concurrent.TimeUnit.SECONDS), "Damaged startup did not exit");
            assertNotEquals(0, refused.exitValue(), "A partial ledger must not be silently rebuilt");
        }
    }

    private static final class Ui implements AutoCloseable {
        final Path data;
        final int port;
        final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        final HttpClient client = HttpClient.newBuilder().cookieHandler(cookies).connectTimeout(Duration.ofSeconds(2)).build();
        Process process;

        private Ui(Path data, int port) { this.data = data; this.port = port; }
        static Ui start(Path data) throws Exception {
            Files.createDirectories(data);
            Ui ui = new Ui(data, freePortBase());
            ui.startAgain();
            return ui;
        }
        void startAgain() throws Exception {
            process = startProcess();
            long until = System.nanoTime() + Duration.ofSeconds(5).toNanos();
            Exception lastFailure = null;
            while (System.nanoTime() < until) {
                if (!process.isAlive()) throw new AssertionError("UI process exited during startup: " + process.exitValue() + "\n" + startupLog());
                try { get("wallet", "/"); return; } catch (Exception notReady) { lastFailure = notReady; Thread.sleep(100); }
            }
            if (lastFailure instanceof ConnectException && lastFailure.getMessage().contains("Permission denied")) {
                stop();
                assumeTrue(false, "This environment blocks loopback HTTP connections from test processes.");
            }
            throw new AssertionError("UI did not become ready; last request failed: " + lastFailure + "\n" + startupLog());
        }
        Process startProcess() throws IOException {
            String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
            return new ProcessBuilder(java, "-Dhumanchain.dataDir=" + data,
                    "-Dhumanchain.portBase=" + port, "-cp", System.getProperty("java.class.path"),
                    "com.humanchain.demo.Main", "--ui")
                    .redirectErrorStream(true).redirectOutput(logPath().toFile()).start();
        }
        String origin(String service) { return "http://127.0.0.1:" + (port + offset(service)); }
        String url(String service, String path) { return origin(service) + path; }
        String get(String service, String path) throws Exception {
            return client.send(HttpRequest.newBuilder(URI.create(url(service, path))).timeout(Duration.ofSeconds(1)).GET().build(), HttpResponse.BodyHandlers.ofString()).body();
        }
        String post(String service, String path, Map<String,String> values, String origin) throws Exception {
            String body = values.entrySet().stream().map(e -> enc(e.getKey()) + "=" + enc(e.getValue())).collect(java.util.stream.Collectors.joining("&"));
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url(service, path)))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body));
            if (origin != null) request.header("Origin", origin);
            return client.send(request.build(), HttpResponse.BodyHandlers.ofString()).body();
        }
        void createWallet() throws Exception {
            String page = post("wallet", "/", Map.of("action", "create", "password", "integration-password"), null);
            assertTrue(page.contains("Wallet created"), page);
        }
        void issueAndRegister() throws Exception {
            String issued = post("wallet", "/", Map.of("action", "issue", "document", "PT-SIM-0001"), null);
            assertTrue(issued.contains("Credential issued"), issued);
            String registered = post("wallet", "/", Map.of("action", "register-chain"), null);
            assertTrue(registered.contains("Commitment mined in block 1"), registered);
        }
        void stop() throws InterruptedException {
            if (process != null && process.isAlive()) {
                process.destroy();
                if (!process.waitFor(3, java.util.concurrent.TimeUnit.SECONDS)) process.destroyForcibly().waitFor();
            }
        }
        String startupLog() {
            try { return Files.readString(logPath()); }
            catch (IOException ignored) { return "(no child process log)"; }
        }
        Path logPath() { return data.resolveSibling(data.getFileName() + "-ui-process.log"); }
        @Override public void close() throws Exception { stop(); }
        private static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }
        private static int offset(String service) { return switch (service) { case "issuer" -> 1; case "registry" -> 2; case "forum" -> 3; case "voting" -> 4; default -> 0; }; }
        private static int freePortBase() throws IOException {
            for (int attempt = 0; attempt < 100; attempt++) {
                int candidate = ThreadLocalRandom.current().nextInt(20_000, 50_000);
                List<ServerSocket> sockets = new ArrayList<>();
                try {
                    for (int i = 0; i < 5; i++) sockets.add(new ServerSocket(candidate + i));
                    return candidate;
                } catch (IOException busy) {
                    // Retry with another contiguous range.
                } finally { for (ServerSocket socket : sockets) try { socket.close(); } catch (IOException ignored) { } }
            }
            throw new IOException("Could not find five consecutive free test ports");
        }
    }
}
