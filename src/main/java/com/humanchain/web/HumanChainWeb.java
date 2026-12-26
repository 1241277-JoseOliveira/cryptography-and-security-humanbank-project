package com.humanchain.web;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.HumanChainApp;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.Block;
import com.humanchain.chain.ChainTamperer;
import com.humanchain.chain.InvalidCredentialException;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.wallet.UserWallet;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.InetSocketAddress;
import java.net.BindException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/** Local, single-process web demonstration. Every listener is restricted to loopback. */
public final class HumanChainWeb {
    private static final String DATA_DIR = System.getProperty("humanchain.dataDir", "data");
    private static DocumentRegistry DOCUMENTS;
    private static RsaBlindSignature.RsaKeyPair ISSUER_KEYS;
    private static CredentialIssuer ISSUER;
    private static Blockchain CHAIN;
    private static RevocationRegistry REVOCATIONS;
    private static HumanChainApp FORUM;
    private static HumanChainApp VOTING;
    private static final Map<String, String> sessions = new HashMap<>();
    private static final Map<String, UserWallet> wallets = new HashMap<>();
    private static final List<String> posts = new CopyOnWriteArrayList<>();
    private static final Map<String, String> votes = new HashMap<>();
    private static final List<String> trace = new CopyOnWriteArrayList<>();
    private static volatile String issuerView = "No credential request yet.";
    private static final List<HttpServer> servers = new ArrayList<>();
    private static final Object lock = new Object();

    static { initializeFromDisk(); }

    private HumanChainWeb() {}

    public static void launch() throws IOException {
        String[] names = {"wallet", "issuer", "registry", "forum", "voting"};
        int basePort = basePort();
        int[] ports = {basePort, basePort + 1, basePort + 2, basePort + 3, basePort + 4};
        for (int i = 0; i < ports.length; i++) {
            try {
                HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", ports[i]), 0);
                String service = names[i];
                server.createContext("/", exchange -> handle(exchange, service));
                server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool(r -> {
                    Thread thread = new Thread(r, "humanchain-" + service);
                    thread.setDaemon(true);
                    return thread;
                }));
                servers.add(server);
            } catch (BindException busy) {
                servers.forEach(server -> server.stop(0));
                servers.clear();
                throw new IOException("Cannot start the " + names[i] + " service: port " + ports[i]
                        + " is already in use. Stop the previous HumanChain process or free that port.", busy);
            }
        }
        servers.forEach(HttpServer::start);
        System.out.println("HumanChain local services are running:");
        for (int i = 0; i < ports.length; i++) System.out.println("  " + names[i] + ": http://127.0.0.1:" + ports[i]);
        System.out.println("Press Ctrl+C to stop.");
    }

    private static void handle(HttpExchange exchange, String service) throws IOException {
        String message = "";
        String responseCookie = cookieName(service);
        String responseSid = cookie(exchange, "hc_wallet");
        boolean clearSessionCookies = false;
        try {
            Map<String, String> form = readForm(exchange);
            String action = form.getOrDefault("action", "");
            if (exchange.getRequestURI().getPath().equals("/proof")) action = "proof";
            if (exchange.getRequestURI().getPath().equals("/attacks")) action = "attacks";
            String cookieName = "hc_" + service;
            String sid = cookie(exchange, "hc_wallet");
            if (sid.isBlank()) sid = cookie(exchange, cookieName);
            synchronized (lock) {
                if (action.equals("consent")) {
                    String origin = exchange.getRequestHeaders().getFirst("Origin");
                    int expectedPort = basePortFor(service);
                    if (!("http://127.0.0.1:" + expectedPort).equals(origin))
                        throw new IllegalArgumentException("This consent request came from an untrusted local origin.");
                }
                switch (action) {
                    case "create" -> {
                        require(form, "password");
                        UserWallet wallet = UserWallet.generate();
                        sid = java.util.UUID.randomUUID().toString();
                        responseSid = sid;
                        wallets.put(sid, wallet); sessions.put(sid, form.get("password"));
                        wallet.saveEncrypted(Path.of(DATA_DIR, "wallet-" + sid + ".wallet"), form.get("password").toCharArray());
                        message = "Wallet created and encrypted on this device. Wallet file ID: " + sid;
                        record("Wallet generated; secret and private keys remain inside the wallet.");
                    }
                    case "unlock" -> {
                        require(form, "password");
                        sid = form.getOrDefault("walletId", sid);
                        UserWallet wallet = UserWallet.loadEncrypted(Path.of(DATA_DIR, "wallet-" + sid + ".wallet"), form.get("password").toCharArray());
                        wallets.put(sid, wallet); sessions.put(sid, form.get("password"));
                        responseSid = sid;
                        message = "Wallet unlocked.";
                    }
                    case "issue" -> {
                        UserWallet wallet = wallet(sid); SimulatedDocument doc = DOCUMENTS.findByNumber(require(form,"document")).orElseThrow(() -> new IllegalArgumentException("Unknown fictional document."));
                        var request = wallet.createBlindedRequest(ISSUER.getPublicKey());
                        issuerView = "Document: " + doc.documentNumber() + " (fictional) · Blinded request: " + request.blindedMessage().toString(16);
                        var blindSignature = ISSUER.issueBlindCredential(doc, request.blindedMessage());
                        wallet.receiveBlindSignature(blindSignature, request, ISSUER.getPublicKey());
                        wallet.saveEncrypted(Path.of(DATA_DIR, "wallet-" + sid + ".wallet"), sessions.get(sid).toCharArray());
                        saveIssuerHistory();
                        message = "Credential issued: request blinded, issuer signed the blinded value, wallet unblinded and verified it.";
                        record("Wallet → issuer: fictional document + blinded request. Issuer → wallet: blind signature. Commitment never disclosed to issuer.");
                    }
                    case "register-chain" -> {
                        UserWallet wallet = wallet(sid); wallet.registerOn(CHAIN); var block = CHAIN.mineBlock();
                        saveChain();
                        message = "Commitment mined in block " + block.getIndex() + "."; record("Wallet → registry: commitment and blind-signed credential; block mined.");
                    }
                    case "consent" -> {
                        UserWallet wallet = wallet(sid); String target = require(form,"app"); HumanChainApp app = app(target);
                        String nullifier = wallet.generateNullifier(target);
                        if (!app.isRegistered(nullifier)) {
                            RegistrationRequest request = wallet.createRegistrationRequest(app.createRegistrationChallenge(), CHAIN);
                            app.register(request);
                            saveAccount(target, request);
                        }
                        AuthChallenge challenge = app.createChallenge(nullifier);
                        boolean accepted = app.verifyChallengeResponse(wallet.signChallenge(challenge));
                        if (!accepted) throw new IllegalStateException("Authentication was rejected.");
                        wallet.saveEncrypted(Path.of(DATA_DIR, "wallet-" + sid + ".wallet"), sessions.get(sid).toCharArray());
                        sid = sid + ":" + target;
                        sessions.put(sid, nullifier);
                        responseCookie = "hc_" + target;
                        responseSid = sid.substring(0, sid.indexOf(':'));
                        message = "Consent recorded. Shared: commitment, Merkle proof, app-scoped nullifier, app public key and ownership signature. Authentication succeeded.";
                        record("User clicked consent for " + target + "; wallet signed a one-use registration challenge and then a one-use login challenge.");
                    }
                    case "post" -> {
                        requireLogin(exchange, "forum"); String text = require(form,"text");
                        String user = sessions.get(cookie(exchange,"hc_forum") + ":forum"); posts.add("Human " + shortId(user) + ": " + clean(text)); saveLines("forum.posts", posts); message = "Post published.";
                    }
                    case "vote" -> {
                        requireLogin(exchange, "voting"); String user = sessions.get(cookie(exchange,"hc_voting") + ":voting");
                        if (votes.containsKey(user)) throw new IllegalArgumentException("This account has already voted.");
                        votes.put(user, require(form,"choice")); message = "Vote recorded. A second vote is rejected.";
                        saveLines("votes", votes.entrySet().stream().map(e -> enc(e.getKey())+"|"+enc(e.getValue())).toList());
                    }
                    case "revoke" -> { boolean ok = wallet(sid).revokeOn(REVOCATIONS); if(ok)saveLines("revocations", REVOCATIONS.getRevokedCommitments()); message = ok ? "Credential revoked. Applications now reject it." : "Revocation failed: wallet proof did not match."; }
                    case "mine" -> { var block = CHAIN.mineBlock(); message = "Pending commitments mined in block " + block.getIndex() + "."; }
                    case "reset" -> {
                        String origin = exchange.getRequestHeaders().getFirst("Origin");
                        int expectedPort = basePortFor(service);
                        if (!("http://127.0.0.1:" + expectedPort).equals(origin))
                            throw new IllegalArgumentException("Reset is accepted only from the matching local HumanChain page.");
                        if (!wallets.containsKey(cookie(exchange, "hc_wallet")))
                            throw new IllegalArgumentException("Unlock a wallet before resetting local HumanChain data.");
                        if (!"yes".equals(form.get("confirmReset")))
                            throw new IllegalArgumentException("Select the confirmation box before resetting local data.");
                        try (var files = Files.list(Path.of(DATA_DIR))) {
                            files.forEach(path -> { try { Files.deleteIfExists(path); } catch (IOException e) { throw new java.io.UncheckedIOException(e); } });
                        } catch (IOException | java.io.UncheckedIOException e) {
                            throw new IllegalStateException("Could not clear local data files.", e);
                        }
                        initializeFreshState();
                        clearSessionCookies = true;
                        responseSid = "";
                        message = "Local data and in-memory state have been reset. Create a new wallet to continue.";
                    }
                    case "proof" -> {
                        String commitment = require(form, "commitment");
                        var proof = CHAIN.generateInclusionProof(commitment);
                        message = proof.map(p -> "Valid inclusion proof for block " + p.blockIndex() + " with " + p.steps().size() + " Merkle steps.").orElse("Commitment not found in the mined registry.");
                    }
                    case "attacks" -> {
                        message = runLiveAttackLab();
                    }
                    default -> { }
                }
            }
        } catch (Exception e) {
            message = e.getMessage() == null ? "Request could not be completed." : e.getMessage();
        }
        if (clearSessionCookies) {
            for (String name : List.of("hc_wallet", "hc_forum", "hc_voting"))
                exchange.getResponseHeaders().add("Set-Cookie", name + "=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict");
        }
        String requestedApp = queryParam(exchange.getRequestURI().getRawQuery(), "app");
        respond(exchange, page(service, message, cookieName(service), responseSid, requestedApp), responseCookie, responseSid);
    }

    private static String page(String service, String message, String cookieName, String sid, String requestedApp) {
        String title = switch (service) { case "wallet" -> "HumanChain Wallet"; case "issuer" -> "Credential Issuer"; case "registry" -> "Registry Explorer"; case "forum" -> "Human Forum"; default -> "One Person, One Vote"; };
        StringBuilder body = new StringBuilder();
        body.append("<nav><a href='http://127.0.0.1:"+basePort()+"'>Wallet</a><a href='http://127.0.0.1:"+(basePort()+1)+"'>Issuer</a><a href='http://127.0.0.1:"+(basePort()+2)+"'>Registry</a><a href='http://127.0.0.1:"+(basePort()+3)+"'>Forum</a><a href='http://127.0.0.1:"+(basePort()+4)+"'>Voting</a></nav>");
        if (!message.isBlank()) body.append("<aside>").append(escape(message)).append("</aside>");
        switch (service) {
            case "wallet" -> body.append("<section><h2>Your encrypted wallet</h2><form method=post><input type=hidden name=action value=create><label>Create wallet password</label><input name=password type=password minlength=8 required><button>Create wallet</button></form><p>The encrypted wallet file is stored locally. Keep the wallet cookie value to reopen the same wallet after restart.</p><form method=post><input type=hidden name=action value=unlock><label>Wallet file ID</label><input name=walletId placeholder='Wallet cookie value'><label>Password</label><input name=password type=password required><button>Unlock wallet</button></form><form method=post><input type=hidden name=action value=issue><label>Fictional document</label><select name=document><option>PT-SIM-0001</option><option>PT-SIM-0002</option><option>PT-SIM-0003</option><option>PT-SIM-0004</option></select><button>Request credential</button></form><form method=post><input type=hidden name=action value=register-chain><button>Register on HumanChain</button></form><form method=post><input type=hidden name=action value=revoke><button class=danger>Revoke my credential</button></form></section><section><h2>Consent before sharing</h2><p>The app will receive your public commitment and membership proof. Your wallet signs only after you click.</p><a class=buttonlink href='/?app=forum'>Review Forum sign-in</a> <a class=buttonlink href='/?app=voting'>Review Voting sign-in</a></section>");
            case "issuer" -> body.append("<section><h2>Fictional document issuer</h2><p>Choose a fictional document from the wallet to request a blind signature. The issuer validates expiry and prevents a second request.</p><p>Registered issuance records: ").append(ISSUER.issuedCount()).append("</p><h3>What the issuer sees</h3><article>").append(escape(issuerView)).append("</article><p>The public commitment is never sent to this service.</p><h3>Protocol steps</h3><ol><li>Wallet blinds the credential message.</li><li>Issuer validates the fictional document and signs the blinded value.</li><li>Wallet removes the blinding factor.</li><li>Wallet verifies the resulting signature.</li></ol></section>");
            case "registry" -> {
                var audit = validateStoredChain();
                body.append("<section><h2>Public registry</h2><p>Height: ").append(CHAIN.height()).append(" | Humans: ").append(CHAIN.totalCommitments()).append(" | Pending: ").append(CHAIN.pendingCount()).append("</p><p>Integrity: ");
                if (audit.valid()) body.append("VALID - ").append(escape(audit.reason()));
                else body.append("<strong class=invalid>INVALID at block ").append(audit.invalidBlockIndex()).append(": ").append(escape(audit.reason())).append("</strong>");
                body.append("</p><form method=post><input type=hidden name=action value=mine><button>Mine pending registrations</button></form><form method=post><input name=commitment placeholder='Commitment for inclusion proof'><button formaction='/proof'>Verify inclusion proof</button></form><h3>Blocks</h3>");
                for (Block block : CHAIN.getBlocks()) body.append("<article class='").append(!audit.valid() && block.getIndex() == audit.invalidBlockIndex() ? "invalid" : "").append("'>Block #").append(block.getIndex()).append(" | ").append(block.getCommitmentCount()).append(" commitments | root ").append(block.getMerkleRoot()).append("</article>");
                body.append("</section><section><h2>Security demonstrations</h2><form method=post><button formaction='/attacks'>Run attack lab</button></form></section>");
            }
            case "forum" -> { body.append("<section><h2>Human forum</h2><p>Session: ").append(sessions.get(sid + ":forum") == null ? "Not signed in" : "Signed in as Human " + shortId(sessions.get(sid + ":forum"))).append("</p><a class=buttonlink href='http://127.0.0.1:"+basePort()+"/?app=forum'>Sign in with HumanChain</a><form method=post><input type=hidden name=action value=post><textarea name=text placeholder='Write a post' required></textarea><button>Publish</button></form><h3>Recent posts</h3>"); posts.forEach(p -> body.append("<article>").append(escape(p)).append("</article>")); body.append("</section>"); }
            default -> { body.append("<section><h2>Community poll</h2><p>Session: ").append(sessions.get(sid + ":voting") == null ? "Not signed in" : "Signed in as Human " + shortId(sessions.get(sid + ":voting"))).append("</p><h3>Which security topic should the next workshop cover?</h3><a class=buttonlink href='http://127.0.0.1:"+basePort()+"/?app=voting'>Sign in with HumanChain</a><form method=post><input type=hidden name=action value=vote><label>Your choice</label><select name=choice><option value='Option A'>Hardware security</option><option value='Option B'>Zero-knowledge proofs</option></select><button>Cast one vote</button></form><h3>Results</h3><p>Hardware security: ").append(votes.values().stream().filter("Option A"::equals).count()).append(" votes</p><p>Zero-knowledge proofs: ").append(votes.values().stream().filter("Option B"::equals).count()).append(" votes</p><p>Total votes: ").append(votes.size()).append("</p></section>"); }
        }
        if (service.equals("wallet") && ("forum".equals(requestedApp) || "voting".equals(requestedApp))) {
            UserWallet consentWallet = wallets.get(sid);
            body.append("<section><h2>Review sign-in request</h2><p>Destination application: <strong>").append(escape(requestedApp)).append("</strong></p>");
            if (consentWallet == null) {
                body.append("<p>Unlock your wallet above before approving this request.</p>");
            } else {
                body.append("<p>After you approve, this application receives:</p><ul><li>Public commitment: <code>").append(escape(consentWallet.getCommitment())).append("</code></li><li>Merkle membership proof for that commitment</li><li>Application-specific nullifier</li><li>Application-specific authentication public key</li><li>Identity public key, revocation hash, one-use nonce, and ownership signature</li></ul><p>Your wallet secret and private keys are not included. The wallet will sign only after you click.</p><form method=post><input type=hidden name=action value=consent><input type=hidden name=app value='").append(escape(requestedApp)).append("'><button>Approve and sign in</button></form>");
            }
            body.append("</section>");
        }
        if (service.equals("registry")) body.append("<section><h2>Protocol trace</h2>").append(trace.stream().skip(Math.max(0, trace.size()-12)).map(t -> "<article>"+escape(t)+"</article>").reduce("",String::concat)).append("</section>");
        body.append("<form method=post><input type=hidden name=action value=reset><label><input type=checkbox name=confirmReset value=yes required> I understand this clears all local HumanChain data</label><button class=danger>Reset local data</button></form>");
        return "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'><title>"+title+"</title><style>body{margin:0;background:#f2f5f8;color:#14212b;font:16px system-ui}header{background:#102a43;color:white;padding:28px max(24px,calc((100% - 980px)/2))}main{max-width:980px;margin:24px auto;padding:0 16px}nav{display:flex;gap:18px;flex-wrap:wrap;background:#173f5f;padding:14px max(24px,calc((100% - 980px)/2))}nav a{color:white}.buttonlink{display:inline-block;background:#087e76;color:white;border-radius:7px;padding:11px 16px;text-decoration:none}section,aside{background:white;border:1px solid #d5dee7;border-radius:12px;padding:22px;margin:16px 0;box-shadow:0 4px 16px #132f4c0c}aside{border-left:5px solid #167d6b;white-space:pre-line}form{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:14px 0}input,select,textarea{padding:10px;border:1px solid #9aabba;border-radius:6px}textarea{width:60%;height:70px}button{background:#087e76;color:white;border:0;border-radius:7px;padding:11px 16px;cursor:pointer}.danger{background:#9c3440}.invalid{color:#a5162b;background:#fff0f1;border-left:4px solid #a5162b}article{padding:10px;border-bottom:1px solid #e5ebf0}</style><header><h1>"+title+"</h1><p>Privacy-preserving proof of personhood · Local demonstration</p></header><main>"+body+"</main></html>";
    }

    private static UserWallet wallet(String sid) { UserWallet w = wallets.get(sid); if (w == null) throw new IllegalArgumentException("Create or unlock the wallet first."); return w; }
    private static HumanChainApp app(String id) { return "forum".equals(id) ? FORUM : "voting".equals(id) ? VOTING : throwBadApp(); }
    private static int basePort() { return Integer.getInteger("humanchain.portBase", 8080); }
    private static int basePortFor(String service) {
        return basePort() + switch (service) { case "issuer" -> 1; case "registry" -> 2; case "forum" -> 3; case "voting" -> 4; default -> 0; };
    }
    private static HumanChainApp throwBadApp() { throw new IllegalArgumentException("Unknown application."); }
    private static String require(Map<String,String> m,String k) { String v=m.get(k); if(v==null||v.isBlank())throw new IllegalArgumentException("Please provide "+k+"."); return v; }
    private static String cookie(HttpExchange e,String name) { String h=e.getRequestHeaders().getFirst("Cookie"); if(h==null)return ""; for(String item:h.split(";")){String[] p=item.trim().split("=",2);if(p.length==2&&p[0].equals(name))return p[1];}return ""; }
    private static String queryParam(String query, String wanted) {
        if (query == null || query.isBlank()) return "";
        for (String pair : query.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length == 2 && URLDecoder.decode(parts[0], StandardCharsets.UTF_8).equals(wanted))
                return URLDecoder.decode(parts[1], StandardCharsets.UTF_8);
        }
        return "";
    }
    private static String sid(HttpExchange e,String service) { return cookie(e,"hc_"+service); }
    private static String cookieName(String service) { return "hc_"+service; }
    private static Map<String,String> readForm(HttpExchange e) throws IOException { Map<String,String> out=new HashMap<>(); if(!e.getRequestMethod().equalsIgnoreCase("POST"))return out; String s=new String(e.getRequestBody().readAllBytes(),StandardCharsets.UTF_8); for(String pair:s.split("&")){String[] p=pair.split("=",2);if(p.length==2)out.put(URLDecoder.decode(p[0],StandardCharsets.UTF_8),URLDecoder.decode(p[1],StandardCharsets.UTF_8));}return out; }
    private static void respond(HttpExchange e,String html,String cookieName,String sid) throws IOException { byte[] data=html.getBytes(StandardCharsets.UTF_8); e.getResponseHeaders().set("Content-Type","text/html; charset=utf-8"); e.getResponseHeaders().set("X-Content-Type-Options","nosniff"); e.getResponseHeaders().set("Content-Security-Policy","default-src 'self'; style-src 'unsafe-inline'"); if(sid!=null&&!sid.isBlank())e.getResponseHeaders().add("Set-Cookie",cookieName+"="+sid+"; HttpOnly; SameSite=Strict; Path=/"); e.sendResponseHeaders(200,data.length); try(var os=e.getResponseBody()){os.write(data);} }
    private static void record(String value) { trace.add(value); }
    private static void initializeFromDisk() {
        Path data = Path.of(DATA_DIR);
        Path snapshot = data.resolve("chain.snapshot");
        try {
            if (!Files.exists(data) || isDirectoryEmpty(data)) {
                initializeFreshState();
                return;
            }
        } catch (IOException e) {
            throw new IllegalStateException("Cannot inspect local HumanChain data.", e);
        }
        if (!Files.exists(snapshot))
            throw new IllegalStateException("The chain snapshot is missing while other local state exists. Refusing to migrate or rebuild the ledger. Run --reset-data to start over.");
        DOCUMENTS = DocumentRegistry.createSampleRegistry();
        ISSUER_KEYS = loadIssuerKeys();
        ISSUER = loadIssuer();
        CHAIN = loadChain();
        REVOCATIONS = new RevocationRegistry();
        FORUM = new HumanChainApp("forum", CHAIN, java.time.Clock.systemUTC(), 60_000, REVOCATIONS);
        VOTING = new HumanChainApp("voting", CHAIN, java.time.Clock.systemUTC(), 60_000, REVOCATIONS);
        loadLines("forum.accounts").forEach(line -> restoreAccount(FORUM, line));
        loadLines("voting.accounts").forEach(line -> restoreAccount(VOTING, line));
        loadLines("revocations").forEach(REVOCATIONS::restoreRevokedCommitment);
        posts.clear(); posts.addAll(loadLines("forum.posts"));
        votes.clear();
        for (String line : loadLines("votes")) {
            String[] parts = line.split("\\|", 2);
            if (parts.length == 2) votes.put(dec(parts[0]), dec(parts[1]));
        }
    }
    private static boolean isDirectoryEmpty(Path directory) throws IOException {
        try (var files = Files.list(directory)) { return files.findAny().isEmpty(); }
    }
    private static void initializeFreshState() {
        DOCUMENTS = DocumentRegistry.createSampleRegistry();
        ISSUER_KEYS = RsaBlindSignature.generateKeyPair();
        saveIssuerKeys();
        ISSUER = new CredentialIssuer(DOCUMENTS, ISSUER_KEYS, java.time.Clock.systemUTC());
        CHAIN = new Blockchain(1, ISSUER_KEYS.publicKey());
        REVOCATIONS = new RevocationRegistry();
        FORUM = new HumanChainApp("forum", CHAIN, java.time.Clock.systemUTC(), 60_000, REVOCATIONS);
        VOTING = new HumanChainApp("voting", CHAIN, java.time.Clock.systemUTC(), 60_000, REVOCATIONS);
        saveChain();
        issuerView = "No credential request yet.";
        trace.clear();
        posts.clear(); votes.clear();
        wallets.values().forEach(UserWallet::destroy);
        wallets.clear(); sessions.clear();
    }
    private static RsaBlindSignature.RsaKeyPair loadIssuerKeys() {
        try {
            Files.createDirectories(Path.of(DATA_DIR));
            Path file = Path.of(DATA_DIR, "issuer-key");
            if (Files.exists(file)) {
                String[] p = Files.readString(file, StandardCharsets.UTF_8).trim().split("\\|");
                var n = new java.math.BigInteger(p[0]);
                return new RsaBlindSignature.RsaKeyPair(
                        new com.humanchain.issuer.RsaPublicKey(n, new java.math.BigInteger(p[1])),
                        new com.humanchain.issuer.RsaPrivateKey(n, new java.math.BigInteger(p[2])));
            }
            var pair = RsaBlindSignature.generateKeyPair();
            Files.writeString(file, pair.publicKey().modulus()+"|"+pair.publicKey().publicExponent()+"|"+pair.privateKey().privateExponent(), StandardCharsets.UTF_8);
            return pair;
        } catch (IOException e) { throw new IllegalStateException("Cannot load the local issuer key.", e); }
    }
    private static void saveIssuerKeys() {
        try {
            Files.createDirectories(Path.of(DATA_DIR));
            Files.writeString(Path.of(DATA_DIR, "issuer-key"), ISSUER_KEYS.publicKey().modulus()+"|"
                    +ISSUER_KEYS.publicKey().publicExponent()+"|"+ISSUER_KEYS.privateKey().privateExponent(), StandardCharsets.UTF_8);
        } catch (IOException e) { throw new IllegalStateException("Cannot persist the local issuer key.", e); }
    }
    private static CredentialIssuer loadIssuer() {
        return new CredentialIssuer(DOCUMENTS, ISSUER_KEYS, java.time.Clock.systemUTC(), new java.util.HashSet<>(loadLines("issued-documents")));
    }
    private static Blockchain loadChain() {
        Path snapshot = Path.of(DATA_DIR, "chain.snapshot");
        if (!Files.exists(snapshot))
            throw new IllegalStateException("The persisted chain snapshot is missing. Refusing to rebuild a partial ledger.");
        try {
                byte[] serialized = Files.readAllBytes(snapshot);
                try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(serialized))) {
                    if (!"HUMANCHAIN-CHAIN-V1".equals(in.readUTF())) throw new IOException("Invalid chain snapshot header.");
                    int difficulty = in.readInt();
                    if (difficulty < 0 || difficulty > 6) throw new IOException("Invalid proof-of-work difficulty in chain snapshot.");
                    int blockCount = in.readInt();
                    if (blockCount < 1 || blockCount > 100_000) throw new IOException("Invalid block count in chain snapshot.");
                    List<Block> blocks = new ArrayList<>();
                    for (int i = 0; i < blockCount; i++) {
                        int index = in.readInt(); long timestamp = in.readLong(); String previousHash = in.readUTF(); long nonce = in.readLong();
                        int entryCount = in.readInt();
                        if (entryCount < 0 || entryCount > 1_000_000) throw new IOException("Invalid commitment count in block snapshot.");
                        List<com.humanchain.chain.CommitmentEntry> entries = new ArrayList<>();
                        for (int j = 0; j < entryCount; j++) {
                            String commitment = in.readUTF(); int signatureCount = in.readInt();
                            if (signatureCount < 0 || signatureCount > 100) throw new IOException("Invalid issuer signature count.");
                            List<SignedCredential> signatures = new ArrayList<>();
                            for (int k = 0; k < signatureCount; k++) signatures.add(new SignedCredential(in.readUTF(), new java.math.BigInteger(in.readUTF(), 16)));
                            entries.add(new com.humanchain.chain.CommitmentEntry(commitment, signatures));
                        }
                        int storedCount = in.readInt(); String storedRoot = in.readUTF(); String storedCredentialRoot = in.readUTF(); String storedHash = in.readUTF();
                        Block block = Block.restore(index, timestamp, previousHash, entries, nonce);
                        if (block.getCommitmentCount() != storedCount || !block.getMerkleRoot().equals(storedRoot)
                                || !block.getCredentialsRoot().equals(storedCredentialRoot) || !block.getHash().equals(storedHash))
                            throw new IOException("Block " + index + " metadata does not match its stored contents.");
                        blocks.add(block);
                    }
                    if (in.read() != -1) throw new IOException("Unexpected trailing data in chain snapshot.");
                    Blockchain chain = Blockchain.restore(difficulty, ISSUER_KEYS.publicKey(), blocks);
                    Path mirror = Path.of(DATA_DIR, "chain.entries");
                    if (!Files.exists(mirror) || !loadLines("chain.entries").equals(chainEntryLines(chain)))
                        throw new IOException("The chain entry audit file is missing or does not match the stored blocks.");
                    return chain;
                }
        } catch (IOException | RuntimeException e) {
            throw new IllegalStateException("The persisted HumanChain ledger is incomplete or invalid: " + e.getMessage(), e);
        }
    }
    private static void saveChain() {
        saveChain(CHAIN);
    }
    private static com.humanchain.chain.ValidationResult validateStoredChain() {
        var inMemory = CHAIN.validate();
        if (!inMemory.valid()) return inMemory;
        List<String> expectedEntries = chainEntryLines(CHAIN);
        List<String> storedEntries;
        try { storedEntries = loadLines("chain.entries"); }
        catch (RuntimeException e) { return com.humanchain.chain.ValidationResult.invalid(0, e.getMessage()); }
        if (!expectedEntries.equals(storedEntries)) {
            int row = 0;
            for (Block block : CHAIN.getBlocks()) {
                if (row + block.getEntries().size() > Math.min(expectedEntries.size(), storedEntries.size()))
                    return com.humanchain.chain.ValidationResult.invalid(block.getIndex(), "Persisted chain entry audit file is missing or has changed entries.");
                for (int j = 0; j < block.getEntries().size(); j++, row++) {
                    if (row >= storedEntries.size() || !expectedEntries.get(row).equals(storedEntries.get(row)))
                        return com.humanchain.chain.ValidationResult.invalid(block.getIndex(), "Persisted chain entry audit file is missing or has changed entries.");
                }
            }
            int lastBlock = CHAIN.height() - 1;
            return com.humanchain.chain.ValidationResult.invalid(lastBlock, "Persisted chain entry audit file contains extra or reordered entries.");
        }
        try {
            Blockchain persisted = loadChain();
            if (persisted.height() != CHAIN.height())
                return com.humanchain.chain.ValidationResult.invalid(Math.min(persisted.height(), CHAIN.height()), "Persisted block count differs from the active ledger.");
            for (int i = 0; i < CHAIN.height(); i++) {
                Block live = CHAIN.getBlock(i), disk = persisted.getBlock(i);
                if (live.getTimestamp() != disk.getTimestamp() || live.getNonce() != disk.getNonce()
                        || !live.getPreviousHash().equals(disk.getPreviousHash()) || !live.getHash().equals(disk.getHash())
                        || !live.getEntries().equals(disk.getEntries()))
                    return com.humanchain.chain.ValidationResult.invalid(i, "Persisted block differs from the active ledger.");
            }
            return com.humanchain.chain.ValidationResult.ok();
        } catch (RuntimeException e) {
            java.util.regex.Matcher match = java.util.regex.Pattern.compile("(?i)block\\s+(\\d+)").matcher(String.valueOf(e.getMessage()));
            int index = match.find() ? Integer.parseInt(match.group(1)) : 0;
            return com.humanchain.chain.ValidationResult.invalid(index, e.getMessage());
        }
    }
    private static void saveChain(Blockchain chain) {
        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(bytes)) {
                out.writeUTF("HUMANCHAIN-CHAIN-V1"); out.writeInt(chain.getDifficulty()); out.writeInt(chain.height());
                for (Block block : chain.getBlocks()) {
                    out.writeInt(block.getIndex()); out.writeLong(block.getTimestamp()); out.writeUTF(block.getPreviousHash()); out.writeLong(block.getNonce());
                    out.writeInt(block.getEntries().size());
                    for (var entry : block.getEntries()) {
                        out.writeUTF(entry.commitment()); out.writeInt(entry.issuerCredentials().size());
                        for (SignedCredential signature : entry.issuerCredentials()) { out.writeUTF(signature.payload()); out.writeUTF(signature.signatureHex()); }
                    }
                    out.writeInt(block.getCommitmentCount()); out.writeUTF(block.getMerkleRoot()); out.writeUTF(block.getCredentialsRoot()); out.writeUTF(block.getHash());
                }
            }
            Path file = Path.of(DATA_DIR, "chain.snapshot");
            Path temp = Path.of(DATA_DIR, "chain.snapshot.tmp");
            Files.createDirectories(Path.of(DATA_DIR)); Files.write(temp, bytes.toByteArray());
            try { Files.move(temp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE); }
            catch (java.nio.file.AtomicMoveNotSupportedException ignored) { Files.move(temp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING); }
            saveLines("chain.entries", chainEntryLines(chain));
            Files.writeString(Path.of(DATA_DIR, "chain.format"), "HUMANCHAIN-CHAIN-V1", StandardCharsets.UTF_8);
        } catch (IOException e) { throw new IllegalStateException("Cannot persist the complete blockchain snapshot.", e); }
    }
    private static List<String> chainEntryLines(Blockchain chain) {
        return chain.getBlocks().stream().flatMap(b -> b.getEntries().stream())
                .map(e -> enc(e.commitment())+"|"+e.issuerCredentials().getFirst().signatureHex()).toList();
    }
    private static void saveIssuerHistory() { saveLines("issued-documents", ISSUER.getIssuedDocumentHashes()); }
    private static void saveAccount(String service, RegistrationRequest request) {
        String line = enc(request.nullifier())+"|"+enc(request.commitment())+"|"
                +enc(java.util.Base64.getEncoder().encodeToString(request.authPublicKey().getEncoded()))+"|"+System.currentTimeMillis();
        List<String> existing = new ArrayList<>(loadLines(service+".accounts"));
        existing.removeIf(row -> row.startsWith(enc(request.nullifier())+"|")); existing.add(line);
        saveLines(service+".accounts", existing);
    }
    private static void restoreAccount(HumanChainApp app, String line) {
        String[] p = line.split("\\|", 4);
        if (p.length != 4) throw new IllegalStateException("Malformed persisted application account.");
        try {
            String commitment = dec(p[1]);
            if (!CHAIN.containsCommitment(commitment)) throw new IllegalStateException("Persisted account points to a missing chain commitment.");
            app.restoreAccount(dec(p[0]), commitment, java.util.Base64.getDecoder().decode(dec(p[2])), Long.parseLong(p[3]));
        } catch (RuntimeException invalid) {
            throw new IllegalStateException("Persisted application account is invalid: " + invalid.getMessage(), invalid);
        }
    }
    private static List<String> loadLines(String name) {
        try { Path file=Path.of(DATA_DIR,name); return Files.exists(file) ? Files.readAllLines(file,StandardCharsets.UTF_8) : List.of(); }
        catch (IOException e) { throw new IllegalStateException("Cannot read local state: "+name,e); }
    }
    private static void saveLines(String name, java.util.Collection<String> lines) {
        try { Files.createDirectories(Path.of(DATA_DIR)); Files.write(Path.of(DATA_DIR,name),lines,StandardCharsets.UTF_8); }
        catch (IOException e) { throw new IllegalStateException("Cannot save local state: "+name,e); }
    }
    private static String enc(String value) { return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8)); }
    private static String dec(String value) { return new String(java.util.Base64.getUrlDecoder().decode(value),StandardCharsets.UTF_8); }
    private static String runLiveAttackLab() {
        List<String> results = new ArrayList<>();
        var victim = CHAIN.getBlocks().stream().flatMap(b -> b.getCommitments().stream()).findFirst();
        if (victim.isPresent()) {
            UserWallet bot = UserWallet.generate();
            try {
                var proof = CHAIN.generateInclusionProof(victim.get()).orElseThrow();
                var challenge = FORUM.createRegistrationChallenge();
                var spoof = new RegistrationRequest(victim.get(), proof, bot.generateNullifier("forum"),
                        bot.getOrCreateAppPublicKey("forum"), bot.getIdentityPublicKey(), bot.getRevocationHash(),
                        challenge.nonce(), new byte[64]);
                try { FORUM.register(spoof); results.add("NOT BLOCKED: public-commitment takeover"); }
                catch (RuntimeException rejected) { results.add("BLOCKED: public-commitment takeover: " + rejected.getMessage()); }
            } finally { bot.destroy(); }
        } else results.add("PARTIAL: public-commitment takeover: no registered human is available.");

        boolean duplicateBlocked = false;
        boolean replayBlocked = false;
        for (Map.Entry<String, UserWallet> entry : wallets.entrySet()) {
            for (String appId : List.of("forum", "voting")) {
                HumanChainApp app = app(appId);
                String nullifier = entry.getValue().generateNullifier(appId);
                if (!app.isRegistered(nullifier)) continue;
                try { app.register(entry.getValue().createRegistrationRequest(app.createRegistrationChallenge(), CHAIN)); }
                catch (RuntimeException rejected) { duplicateBlocked = true; }
                try {
                    AuthChallenge challenge = app.createChallenge(nullifier);
                    var response = entry.getValue().signChallenge(challenge);
                    app.verifyChallengeResponse(response);
                    replayBlocked = !app.verifyChallengeResponse(response);
                } catch (RuntimeException ignored) { }
            }
        }
        results.add(duplicateBlocked ? "BLOCKED: Sybil duplicate account" : "PARTIAL: Sybil duplicate attempt needs a loaded, signed-in wallet.");
        results.add(replayBlocked ? "BLOCKED: replayed login challenge" : "PARTIAL: replay attempt needs a loaded, signed-in wallet.");

        try {
            Blockchain copy = CHAIN.copyForSimulation();
            if (copy.height() < 2) {
                results.add("PARTIAL: chain tampering needs a registered block.");
            } else {
                Block original = copy.getBlock(1);
                Block altered = Block.restore(original.getIndex(), original.getTimestamp(), "f".repeat(64),
                        original.getEntries(), original.getNonce());
                ChainTamperer.replaceBlockForSimulation(copy, 1, altered);
                var audit = copy.validate();
                results.add(audit.valid() ? "NOT BLOCKED: chain tampering" : "BLOCKED: chain tampering on a copy; audit reports block " + audit.invalidBlockIndex() + ": " + audit.reason());
            }
        } catch (RuntimeException failure) { results.add("PARTIAL: chain tampering: " + failure.getMessage()); }

        try {
            String forgedPayload = "0".repeat(64);
            CHAIN.registerCommitment(forgedPayload, new SignedCredential(forgedPayload, java.math.BigInteger.ONE));
            results.add("NOT BLOCKED: forged credential");
        } catch (RuntimeException rejected) { results.add("BLOCKED: forged credential: " + rejected.getMessage()); }

        try {
            Blockchain issuerAttackCopy = CHAIN.copyForSimulation();
            UserWallet fake = UserWallet.generate();
            var blinded = fake.createBlindedRequest(ISSUER.getPublicKey());
            var signedBlind = RsaBlindSignature.blindSign(blinded.blindedMessage(), ISSUER_KEYS.privateKey());
            fake.receiveBlindSignature(signedBlind, blinded, ISSUER.getPublicKey());
            fake.registerOn(issuerAttackCopy);
            issuerAttackCopy.mineBlock();
            results.add(issuerAttackCopy.containsCommitment(fake.getCommitment())
                    ? "NOT BLOCKED: compromised trusted issuer key can approve a bot on a copy of the running ledger."
                    : "BLOCKED: malicious issuer");
            fake.destroy();
        } catch (RuntimeException failure) { results.add("PARTIAL: malicious issuer: " + failure.getMessage()); }

        record("Attack lab completed against the running apps and isolated copies of the running ledger.");
        return String.join("\n", results);
    }
    private static String clean(String s) { return s.length()>1000?s.substring(0,1000):s; }
    private static String escape(String s) { return s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&#39;"); }
    private static String shortId(String s) { return s == null ? "anonymous" : s.substring(0,Math.min(10,s.length())); }
    private static void requireLogin(HttpExchange e,String appId) {
        String id = cookie(e, "hc_" + appId);
        String nullifier = sessions.get(id + ":" + appId);
        if (id.isBlank() || nullifier == null) throw new IllegalArgumentException("Sign in with HumanChain before continuing.");
        if (!app(appId).isAccountActive(nullifier)) throw new IllegalArgumentException("This account is no longer active because its credential was revoked.");
    }
}
