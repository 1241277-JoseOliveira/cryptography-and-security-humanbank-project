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
import java.net.InetSocketAddress;
import java.net.BindException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/** Local, single-process web demonstration. Every listener is restricted to loopback. */
public final class HumanChainWeb {
    private static final String DATA_DIR = "data";
    private static final DocumentRegistry DOCUMENTS = DocumentRegistry.createSampleRegistry();
    private static final RsaBlindSignature.RsaKeyPair ISSUER_KEYS = loadIssuerKeys();
    private static final CredentialIssuer ISSUER = loadIssuer();
    private static final Blockchain CHAIN = loadChain();
    private static final RevocationRegistry REVOCATIONS = new RevocationRegistry();
    private static final HumanChainApp FORUM = new HumanChainApp("forum", CHAIN, java.time.Clock.systemUTC(), 60_000, REVOCATIONS);
    private static final HumanChainApp VOTING = new HumanChainApp("voting", CHAIN, java.time.Clock.systemUTC(), 60_000, REVOCATIONS);
    private static final Map<String, String> sessions = new HashMap<>();
    private static final Map<String, UserWallet> wallets = new HashMap<>();
    private static final List<String> posts = new CopyOnWriteArrayList<>();
    private static final Map<String, String> votes = new HashMap<>();
    private static final List<String> trace = new CopyOnWriteArrayList<>();
    private static volatile String issuerView = "No credential request yet.";
    private static final List<HttpServer> servers = new ArrayList<>();
    private static final Object lock = new Object();

    static {
        loadLines("forum.accounts").forEach(line -> restoreAccount(FORUM, line));
        loadLines("voting.accounts").forEach(line -> restoreAccount(VOTING, line));
        loadLines("revocations").forEach(REVOCATIONS::restoreRevokedCommitment);
        posts.addAll(loadLines("forum.posts"));
        for (String line : loadLines("votes")) {
            String[] parts = line.split("\\|", 2);
            if (parts.length == 2) votes.put(dec(parts[0]), dec(parts[1]));
        }
    }

    private HumanChainWeb() {}

    public static void launch() throws IOException {
        String[] names = {"wallet", "issuer", "registry", "forum", "voting"};
        int[] ports = {8080, 8081, 8082, 8083, 8084};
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
                    int expectedPort = switch (service) { case "forum" -> 8083; case "voting" -> 8084; default -> 8080; };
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
                        posts.clear(); votes.clear(); wallets.values().forEach(UserWallet::destroy); wallets.clear(); sessions.clear();
                        try (var files = Files.list(Path.of(DATA_DIR))) { files.forEach(path -> { try { Files.deleteIfExists(path); } catch (IOException ignored) { } }); }
                        catch (IOException ignored) { }
                        message = "Local data files cleared. Restart the services to rebuild an empty registry and issuer.";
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
        respond(exchange, page(service, message, cookieName(service), responseSid), responseCookie, responseSid);
    }

    private static String page(String service, String message, String cookieName, String sid) {
        String title = switch (service) { case "wallet" -> "HumanChain Wallet"; case "issuer" -> "Credential Issuer"; case "registry" -> "Registry Explorer"; case "forum" -> "Human Forum"; default -> "One Person, One Vote"; };
        StringBuilder body = new StringBuilder();
        body.append("<nav><a href='http://127.0.0.1:8080'>Wallet</a><a href='http://127.0.0.1:8081'>Issuer</a><a href='http://127.0.0.1:8082'>Registry</a><a href='http://127.0.0.1:8083'>Forum</a><a href='http://127.0.0.1:8084'>Voting</a></nav>");
        if (!message.isBlank()) body.append("<aside>").append(escape(message)).append("</aside>");
        switch (service) {
            case "wallet" -> body.append("<section><h2>Your encrypted wallet</h2><form method=post><input type=hidden name=action value=create><label>Create wallet password</label><input name=password type=password minlength=8 required><button>Create wallet</button></form><p>The encrypted wallet file is stored locally. Keep the wallet cookie value to reopen the same wallet after restart.</p><form method=post><input type=hidden name=action value=unlock><label>Wallet file ID</label><input name=walletId placeholder='Wallet cookie value'><label>Password</label><input name=password type=password required><button>Unlock wallet</button></form><form method=post><input type=hidden name=action value=issue><label>Fictional document</label><select name=document><option>PT-SIM-0001</option><option>PT-SIM-0002</option><option>PT-SIM-0003</option><option>PT-SIM-0004</option></select><button>Request credential</button></form><form method=post><input type=hidden name=action value=register-chain><button>Register on HumanChain</button></form><form method=post><input type=hidden name=action value=revoke><button class=danger>Revoke my credential</button></form></section><section><h2>Consent before sharing</h2><p>The app will receive your public commitment and membership proof. Your wallet signs only after you click.</p><form method=post><input type=hidden name=action value=consent><input type=hidden name=app value=forum><button>Continue to Forum</button></form><form method=post><input type=hidden name=action value=consent><input type=hidden name=app value=voting><button>Continue to Voting</button></form></section>");
            case "issuer" -> body.append("<section><h2>Fictional document issuer</h2><p>Choose a fictional document from the wallet to request a blind signature. The issuer validates expiry and prevents a second request.</p><p>Registered issuance records: ").append(ISSUER.issuedCount()).append("</p><h3>What the issuer sees</h3><article>").append(escape(issuerView)).append("</article><p>The public commitment is never sent to this service.</p><h3>Protocol steps</h3><ol><li>Wallet blinds the credential message.</li><li>Issuer validates the fictional document and signs the blinded value.</li><li>Wallet removes the blinding factor.</li><li>Wallet verifies the resulting signature.</li></ol></section>");
            case "registry" -> { body.append("<section><h2>Public registry</h2><p>Height: ").append(CHAIN.height()).append(" · Humans: ").append(CHAIN.totalCommitments()).append(" · Pending: ").append(CHAIN.pendingCount()).append("</p><p>Integrity: ").append(escape(CHAIN.validate().reason())).append("</p><form method=post><input type=hidden name=action value=mine><button>Mine pending registrations</button></form><form method=post><input name=commitment placeholder='Commitment for inclusion proof'><button formaction='/proof'>Verify inclusion proof</button></form><h3>Blocks</h3>"); for (var b:CHAIN.getBlocks()) body.append("<article>Block #").append(b.getIndex()).append(" · ").append(b.getCommitmentCount()).append(" commitments · root ").append(b.getMerkleRoot()).append("</article>"); body.append("</section><section><h2>Security demonstrations</h2><form method=post><button formaction='/attacks'>Run attack lab</button></form></section>"); }
            case "forum" -> { body.append("<section><h2>Human forum</h2><form method=post><input type=hidden name=action value=consent><input type=hidden name=app value=forum><button>Sign in with HumanChain</button></form><form method=post><input type=hidden name=action value=post><textarea name=text placeholder='Write a post' required></textarea><button>Publish</button></form><h3>Recent posts</h3>"); posts.forEach(p -> body.append("<article>").append(escape(p)).append("</article>")); body.append("</section>"); }
            default -> { body.append("<section><h2>Community poll</h2><form method=post><input type=hidden name=action value=consent><input type=hidden name=app value=voting><button>Sign in with HumanChain</button></form><form method=post><input type=hidden name=action value=vote><label>Your choice</label><select name=choice><option>Option A</option><option>Option B</option></select><button>Cast one vote</button></form><p>Votes recorded: ").append(votes.size()).append("</p></section>"); }
        }
        if (service.equals("registry")) body.append("<section><h2>Protocol trace</h2>").append(trace.stream().skip(Math.max(0, trace.size()-12)).map(t -> "<article>"+escape(t)+"</article>").reduce("",String::concat)).append("</section>");
        body.append("<form method=post><input type=hidden name=action value=reset><button class=danger>Reset local data</button></form>");
        return "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'><title>"+title+"</title><style>body{margin:0;background:#f2f5f8;color:#14212b;font:16px system-ui}header{background:#102a43;color:white;padding:28px max(24px,calc((100% - 980px)/2))}main{max-width:980px;margin:24px auto;padding:0 16px}nav{display:flex;gap:18px;flex-wrap:wrap;background:#173f5f;padding:14px max(24px,calc((100% - 980px)/2))}a{color:white}section,aside{background:white;border:1px solid #d5dee7;border-radius:12px;padding:22px;margin:16px 0;box-shadow:0 4px 16px #132f4c0c}aside{border-left:5px solid #167d6b}form{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:14px 0}input,select,textarea{padding:10px;border:1px solid #9aabba;border-radius:6px}textarea{width:60%;height:70px}button{background:#087e76;color:white;border:0;border-radius:7px;padding:11px 16px;cursor:pointer}.danger{background:#9c3440}article{padding:10px;border-bottom:1px solid #e5ebf0}</style><header><h1>"+title+"</h1><p>Privacy-preserving proof of personhood · Local demonstration</p></header><main>"+body+"</main></html>";
    }

    private static UserWallet wallet(String sid) { UserWallet w = wallets.get(sid); if (w == null) throw new IllegalArgumentException("Create or unlock the wallet first."); return w; }
    private static HumanChainApp app(String id) { return "forum".equals(id) ? FORUM : "voting".equals(id) ? VOTING : throwBadApp(); }
    private static HumanChainApp throwBadApp() { throw new IllegalArgumentException("Unknown application."); }
    private static String require(Map<String,String> m,String k) { String v=m.get(k); if(v==null||v.isBlank())throw new IllegalArgumentException("Please provide "+k+"."); return v; }
    private static String cookie(HttpExchange e,String name) { String h=e.getRequestHeaders().getFirst("Cookie"); if(h==null)return ""; for(String item:h.split(";")){String[] p=item.trim().split("=",2);if(p.length==2&&p[0].equals(name))return p[1];}return ""; }
    private static String sid(HttpExchange e,String service) { return cookie(e,"hc_"+service); }
    private static String cookieName(String service) { return "hc_"+service; }
    private static Map<String,String> readForm(HttpExchange e) throws IOException { Map<String,String> out=new HashMap<>(); if(!e.getRequestMethod().equalsIgnoreCase("POST"))return out; String s=new String(e.getRequestBody().readAllBytes(),StandardCharsets.UTF_8); for(String pair:s.split("&")){String[] p=pair.split("=",2);if(p.length==2)out.put(URLDecoder.decode(p[0],StandardCharsets.UTF_8),URLDecoder.decode(p[1],StandardCharsets.UTF_8));}return out; }
    private static void respond(HttpExchange e,String html,String cookieName,String sid) throws IOException { byte[] data=html.getBytes(StandardCharsets.UTF_8); e.getResponseHeaders().set("Content-Type","text/html; charset=utf-8"); e.getResponseHeaders().set("X-Content-Type-Options","nosniff"); e.getResponseHeaders().set("Content-Security-Policy","default-src 'self'; style-src 'unsafe-inline'"); if(sid!=null&&!sid.isBlank())e.getResponseHeaders().add("Set-Cookie",cookieName+"="+sid+"; HttpOnly; SameSite=Strict; Path=/"); e.sendResponseHeaders(200,data.length); try(var os=e.getResponseBody()){os.write(data);} }
    private static void record(String value) { trace.add(value); }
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
    private static CredentialIssuer loadIssuer() {
        return new CredentialIssuer(DOCUMENTS, ISSUER_KEYS, java.time.Clock.systemUTC(), new java.util.HashSet<>(loadLines("issued-documents")));
    }
    private static Blockchain loadChain() {
        Blockchain chain = new Blockchain(1, ISSUER_KEYS.publicKey());
        for (String line : loadLines("chain.entries")) {
            String[] p = line.split("\\|", 2);
            if (p.length != 2) continue;
            String commitment = dec(p[0]);
            chain.registerCommitment(commitment, new SignedCredential(commitment, new java.math.BigInteger(p[1], 16)));
        }
        if (chain.pendingCount() > 0) chain.mineBlock();
        return chain;
    }
    private static void saveChain() {
        List<String> entries = CHAIN.getBlocks().stream().flatMap(b -> b.getEntries().stream())
                .map(e -> enc(e.commitment())+"|"+e.issuerCredentials().getFirst().signatureHex()).toList();
        saveLines("chain.entries", entries);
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
        if (p.length != 4) return;
        try { app.restoreAccount(dec(p[0]), dec(p[1]), java.util.Base64.getDecoder().decode(dec(p[2])), Long.parseLong(p[3])); }
        catch (RuntimeException ignored) { }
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
                try { FORUM.register(spoof); results.add("NOT BLOCKED · public-commitment takeover"); }
                catch (RuntimeException rejected) { results.add("BLOCKED · public-commitment takeover: " + rejected.getMessage()); }
            } finally { bot.destroy(); }
        } else results.add("PARTIAL · public-commitment takeover: no registered human is available for this demonstration.");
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
        results.add(duplicateBlocked ? "BLOCKED · Sybil duplicate: the running app rejected a second account for the same commitment." : "PARTIAL · Sybil: one account per commitment is enforced; create an app account to exercise the live duplicate attempt.");
        results.add(replayBlocked ? "BLOCKED · replay: the running app consumed the login nonce after its first successful verification." : "PARTIAL · replay: sign in to an app to exercise a live authentication replay.");
        try {
            Blockchain copy = new Blockchain(0);
            copy.addCommitment("simulation-entry"); Block original = copy.mineBlock();
            Block altered = new Block(original.getIndex(), original.getTimestamp(), "f".repeat(64), List.of("changed-entry"));
            ChainTamperer.replaceBlockForSimulation(copy, 1, altered);
            results.add(copy.validate().valid() ? "NOT BLOCKED · chain tampering" : "BLOCKED · chain tampering: audit reports block " + copy.validate().invalidBlockIndex() + " (" + copy.validate().reason() + ").");
        } catch (RuntimeException failure) { results.add("PARTIAL · chain tampering: " + failure.getMessage()); }
        try {
            String forgedPayload = "0".repeat(64);
            CHAIN.registerCommitment(forgedPayload, new SignedCredential(forgedPayload, java.math.BigInteger.ONE));
            results.add("NOT BLOCKED · forged credential");
        } catch (RuntimeException rejected) { results.add("BLOCKED · forged credential: " + rejected.getMessage()); }
        try {
            DocumentRegistry docs = DocumentRegistry.createSampleRegistry(); CredentialIssuer rogue = new CredentialIssuer(docs);
            Blockchain rogueChain = new Blockchain(0, rogue.getPublicKey()); UserWallet fake = UserWallet.generate();
            var blinded = fake.createBlindedRequest(rogue.getPublicKey());
            var signed = rogue.issueBlindCredential(docs.findByNumber("PT-SIM-0003").orElseThrow(), blinded.blindedMessage());
            fake.receiveBlindSignature(signed, blinded, rogue.getPublicKey()); fake.registerOn(rogueChain); rogueChain.mineBlock();
            results.add(rogueChain.containsCommitment(fake.getCommitment()) ? "NOT BLOCKED · malicious issuer: a single trusted issuer can mint credentials." : "BLOCKED · malicious issuer");
            fake.destroy();
        } catch (RuntimeException failure) { results.add("PARTIAL · malicious issuer: " + failure.getMessage()); }
        record("Live attack lab completed against the running application plus an isolated tampering copy.");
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
