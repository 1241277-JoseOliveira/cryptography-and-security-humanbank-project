package com.humanchain.wallet;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.AuthResponse;
import com.humanchain.app.MembershipProofException;
import com.humanchain.app.RegistrationChallenge;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.MerkleInclusionProof;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.issuer.CredentialVerifier;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.RsaPublicKey;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.util.CommitmentFormat;
import com.humanchain.util.Hashing;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Local user wallet holding:
 * <ul>
 *   <li>a 256-bit random master {@code secret} (used to derive nullifiers and revocation sub-secrets);</li>
 *   <li>an Ed25519 {@code identityKeyPair} used to prove ownership of the commitment during app registration;</li>
 *   <li>the public v2 {@code commitment = H("commitment:v2:" || identityPubKey || revocationHash)};</li>
 *   <li>the optional unblinded issuer {@link SignedCredential};</li>
 *   <li>distinct per-application Ed25519 authentication key pairs.</li>
 * </ul>
 * All secrets and private keys stay inside the wallet and are persisted only inside encrypted files
 * produced by {@link WalletStorage}.
 */
public final class UserWallet {

    public static final int SECRET_LENGTH_BYTES = 32;
    private static final byte[] NULLIFIER_DOMAIN_PREFIX =
            "humanchain:nullifier:v1:".getBytes(StandardCharsets.UTF_8);
    private static final byte[] REVOKE_SECRET_DOMAIN_PREFIX =
            "humanchain:revoke-secret:v1:".getBytes(StandardCharsets.UTF_8);
    private static final String AUTH_KEY_ALGORITHM = "Ed25519";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final byte[] secret;
    private final KeyPair identityKeyPair;
    private final String revocationHash;
    private final String commitment;
    private final Map<String, KeyPair> appKeyPairs = new LinkedHashMap<>();
    private SignedCredential credential;
    private boolean destroyed;

    private UserWallet(
            byte[] secret,
            KeyPair identityKeyPair,
            SignedCredential credential,
            Map<String, KeyPair> appKeyPairs) {
        if (secret == null || secret.length < SECRET_LENGTH_BYTES) {
            throw new IllegalArgumentException(
                    "Secret must be at least " + SECRET_LENGTH_BYTES + " bytes.");
        }
        Objects.requireNonNull(identityKeyPair, "identityKeyPair");
        if (!CommitmentFormat.isEd25519PublicKey(identityKeyPair.getPublic())) {
            throw new IllegalArgumentException("Identity key must be Ed25519.");
        }

        this.secret = Arrays.copyOf(secret, secret.length);
        this.identityKeyPair = identityKeyPair;
        this.revocationHash = computeRevocationHashFromSecret(this.secret);
        this.commitment = CommitmentFormat.computeCommitment(identityKeyPair.getPublic(), this.revocationHash);

        if (credential != null) {
            if (!Hashing.constantTimeEquals(this.commitment, credential.payload())) {
                Arrays.fill(this.secret, (byte) 0);
                throw new IllegalArgumentException(
                        "Stored credential payload does not match the wallet commitment.");
            }
            this.credential = credential;
        }
        if (appKeyPairs != null) {
            this.appKeyPairs.putAll(appKeyPairs);
        }
    }

    /**
     * Generates a new wallet with a cryptographically random 256-bit secret and Ed25519 identity key pair.
     */
    public static UserWallet generate() {
        return generate(SECURE_RANDOM);
    }

    /**
     * Generates a new wallet using the supplied {@link SecureRandom}.
     */
    public static UserWallet generate(SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom");
        byte[] generatedSecret = new byte[SECRET_LENGTH_BYTES];
        try {
            secureRandom.nextBytes(generatedSecret);
            KeyPair identityPair = generateEd25519KeyPair(secureRandom);
            return new UserWallet(generatedSecret, identityPair, null, Map.of());
        } finally {
            Arrays.fill(generatedSecret, (byte) 0);
        }
    }

    static UserWallet restoreFromStorage(
            byte[] secret,
            KeyPair identityKeyPair,
            SignedCredential credential,
            Map<String, KeyPair> appKeyPairs) {
        return new UserWallet(secret, identityKeyPair, credential, appKeyPairs);
    }

    /**
     * Returns the public v2 commitment bound to the identity public key and revocation hash.
     */
    public String getCommitment() {
        return commitment;
    }

    /**
     * Returns the wallet's Ed25519 identity public key (never the private key).
     */
    public PublicKey getIdentityPublicKey() {
        return identityKeyPair.getPublic();
    }

    /**
     * Returns the public revocation commitment hash embedded inside {@link #getCommitment()}.
     */
    public String getRevocationHash() {
        return revocationHash;
    }

    /**
     * Creates a blinded RSA signing request bound to this wallet's commitment.
     */
    public RsaBlindSignature.BlindedRequest createBlindedRequest(RsaPublicKey issuerPublicKey) {
        ensureActive();
        return RsaBlindSignature.blind(commitment, issuerPublicKey);
    }

    /**
     * Unblinds the issuer's blind signature, verifies it against {@code issuerPublicKey}, and stores
     * the resulting credential inside this wallet.
     */
    public SignedCredential receiveBlindSignature(
            BigInteger blindSignature,
            RsaBlindSignature.BlindedRequest request,
            RsaPublicKey issuerPublicKey) {
        ensureActive();
        Objects.requireNonNull(request, "request");
        SignedCredential unblinded = RsaBlindSignature.unblind(
                commitment, blindSignature, request.blindingFactor(), issuerPublicKey);
        if (!CredentialVerifier.verify(unblinded, issuerPublicKey)) {
            throw new IllegalStateException("Unblinded credential failed issuer signature verification.");
        }
        this.credential = unblinded;
        return unblinded;
    }

    public void setCredential(SignedCredential credential) {
        ensureActive();
        Objects.requireNonNull(credential, "credential");
        if (!Hashing.constantTimeEquals(this.commitment, credential.payload())) {
            throw new IllegalArgumentException(
                    "Credential payload does not match this wallet's commitment.");
        }
        this.credential = credential;
    }

    public Optional<SignedCredential> getCredential() {
        ensureActive();
        return Optional.ofNullable(credential);
    }

    /**
     * Submits this wallet's public commitment and signed credential to the blockchain registry.
     * The raw secret and private keys never leave the wallet.
     */
    public void registerOn(Blockchain blockchain) {
        ensureActive();
        Objects.requireNonNull(blockchain, "blockchain");
        if (credential == null) {
            throw new IllegalStateException("Wallet does not hold a signed credential yet.");
        }
        blockchain.registerCommitment(commitment, credential);
    }

    /**
     * Derives a deterministic, unlinkable per-application nullifier {@code H(secret || appId)}.
     * Length-prefixing {@code appId} eliminates boundary ambiguity across inputs.
     */
    public String generateNullifier(String appId) {
        ensureActive();
        validateAppId(appId);
        byte[] appIdBytes = appId.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.write(NULLIFIER_DOMAIN_PREFIX);
            dos.writeInt(appIdBytes.length);
            dos.write(appIdBytes);
            dos.write(secret);
            dos.flush();
            byte[] input = baos.toByteArray();
            try {
                return HexFormat.of().formatHex(Hashing.sha256Bytes(input));
            } finally {
                Arrays.fill(input, (byte) 0);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to derive nullifier.", e);
        }
    }

    /**
     * Returns the Ed25519 public key associated with the given application, generating a distinct
     * key pair per application on first use so different apps cannot correlate users by public key.
     */
    public PublicKey getOrCreateAppPublicKey(String appId) {
        ensureActive();
        validateAppId(appId);
        return appKeyPairs.computeIfAbsent(appId, ignored -> generateEd25519KeyPair(SECURE_RANDOM)).getPublic();
    }

    /**
     * Builds a signed {@link RegistrationRequest} answering an application's single-use registration
     * challenge, proving ownership of {@link #getCommitment()} via the wallet's identity key.
     */
    public RegistrationRequest createRegistrationRequest(
            RegistrationChallenge challenge,
            Blockchain blockchain) {
        ensureActive();
        Objects.requireNonNull(challenge, "challenge");
        Objects.requireNonNull(blockchain, "blockchain");
        String appId = challenge.appId();

        MerkleInclusionProof proof = blockchain.generateInclusionProof(commitment)
                .orElseThrow(() -> new MembershipProofException(
                        "Commitment is not yet mined in the blockchain."));
        String nullifier = generateNullifier(appId);
        PublicKey authPublicKey = getOrCreateAppPublicKey(appId);

        byte[] message = CommitmentFormat.canonicalRegistrationBytes(
                appId, challenge.nonce(), nullifier, authPublicKey, revocationHash);
        byte[] ownershipSignature = signEd25519(identityKeyPair, message);

        return new RegistrationRequest(
                commitment,
                proof,
                nullifier,
                authPublicKey,
                identityKeyPair.getPublic(),
                revocationHash,
                challenge.nonce(),
                ownershipSignature);
    }

    /**
     * Signs an application's single-use authentication challenge using the wallet's app-scoped
     * Ed25519 private key without revealing the private key or human secret.
     */
    public AuthResponse signChallenge(AuthChallenge challenge) {
        ensureActive();
        Objects.requireNonNull(challenge, "challenge");
        KeyPair keyPair = appKeyPairs.get(challenge.appId());
        if (keyPair == null) {
            throw new IllegalStateException(
                    "No authentication key registered in this wallet for app: " + challenge.appId());
        }
        String expectedNullifier = generateNullifier(challenge.appId());
        if (!Hashing.constantTimeEquals(expectedNullifier, challenge.nullifier())) {
            throw new IllegalArgumentException(
                    "Challenge nullifier does not belong to this wallet for app: " + challenge.appId());
        }
        byte[] signature = signEd25519(
                keyPair,
                AuthChallenge.canonicalBytes(challenge.appId(), challenge.nullifier(), challenge.nonce()));
        return new AuthResponse(
                challenge.appId(), challenge.nullifier(), challenge.nonce(), signature);
    }

    /**
     * Anonymously revokes this wallet's commitment in the given {@link RevocationRegistry}.
     * Reveals only the domain-separated revocation sub-secret and identity public key — never the
     * main wallet secret or identity private key.
     */
    public boolean revokeOn(RevocationRegistry registry) {
        ensureActive();
        Objects.requireNonNull(registry, "registry");
        byte[] revocationSecret = deriveRevocationSecret(secret);
        try {
            return registry.revoke(commitment, identityKeyPair.getPublic(), revocationSecret);
        } finally {
            Arrays.fill(revocationSecret, (byte) 0);
        }
    }

    public void saveEncrypted(Path path, char[] password) {
        ensureActive();
        WalletStorage.save(this, path, password);
    }

    public void saveEncrypted(Path path, char[] password, int iterations) {
        ensureActive();
        WalletStorage.save(this, path, password, iterations);
    }

    public static UserWallet loadEncrypted(Path path, char[] password) {
        return WalletStorage.load(path, password);
    }

    /**
     * Zeroes out the in-memory secret bytes and drops in-memory key references.
     */
    public void destroy() {
        Arrays.fill(secret, (byte) 0);
        appKeyPairs.clear();
        credential = null;
        destroyed = true;
    }

    public boolean isDestroyed() {
        return destroyed;
    }

    byte[] copySecretForStorage() {
        ensureActive();
        return Arrays.copyOf(secret, secret.length);
    }

    KeyPair getIdentityKeyPairForStorage() {
        ensureActive();
        return identityKeyPair;
    }

    Map<String, KeyPair> getAppKeyPairsForStorage() {
        ensureActive();
        return Collections.unmodifiableMap(new HashMap<>(appKeyPairs));
    }

    private static byte[] deriveRevocationSecret(byte[] secret) {
        byte[] input = new byte[REVOKE_SECRET_DOMAIN_PREFIX.length + secret.length];
        try {
            System.arraycopy(REVOKE_SECRET_DOMAIN_PREFIX, 0, input, 0, REVOKE_SECRET_DOMAIN_PREFIX.length);
            System.arraycopy(secret, 0, input, REVOKE_SECRET_DOMAIN_PREFIX.length, secret.length);
            return Hashing.sha256Bytes(input);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    private static String computeRevocationHashFromSecret(byte[] secret) {
        byte[] revocationSecret = deriveRevocationSecret(secret);
        try {
            return CommitmentFormat.computeRevocationHash(revocationSecret);
        } finally {
            Arrays.fill(revocationSecret, (byte) 0);
        }
    }

    private static byte[] signEd25519(KeyPair keyPair, byte[] message) {
        try {
            Signature signer = Signature.getInstance(AUTH_KEY_ALGORITHM);
            signer.initSign(keyPair.getPrivate(), SECURE_RANDOM);
            signer.update(message);
            return signer.sign();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign Ed25519 message.", e);
        }
    }

    private static KeyPair generateEd25519KeyPair(SecureRandom secureRandom) {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(AUTH_KEY_ALGORITHM);
            kpg.initialize(255, secureRandom);
            return kpg.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Ed25519 KeyPairGenerator not available.", e);
        }
    }

    private static void validateAppId(String appId) {
        if (appId == null || appId.isBlank()) {
            throw new IllegalArgumentException("appId cannot be null or blank.");
        }
    }

    private void ensureActive() {
        if (destroyed) {
            throw new IllegalStateException("Wallet secret has been destroyed.");
        }
    }

    @Override
    public String toString() {
        return "UserWallet{commitment=" + commitment.substring(0, 12) + "..., hasCredential="
                + (credential != null) + ", appKeys=" + appKeyPairs.size() + ", destroyed=" + destroyed + "}";
    }
}
