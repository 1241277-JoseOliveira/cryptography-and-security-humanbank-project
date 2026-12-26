package com.humanchain.wallet;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.AuthResponse;
import com.humanchain.app.MembershipProofException;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Blockchain;
import com.humanchain.chain.MerkleInclusionProof;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.issuer.CredentialVerifier;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.RsaPublicKey;
import com.humanchain.issuer.SignedCredential;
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
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Local user wallet holding the high-entropy secret, its public commitment {@code H(secret)},
 * and the optional unblinded issuer credential. The raw secret never leaves the wallet
 * except inside encrypted storage produced by {@link WalletStorage}.
 */
public final class UserWallet {

    public static final int SECRET_LENGTH_BYTES = 32;
    private static final byte[] COMMITMENT_DOMAIN_PREFIX =
            "humanchain:commitment:v1:".getBytes(StandardCharsets.UTF_8);
    private static final byte[] NULLIFIER_DOMAIN_PREFIX =
            "humanchain:nullifier:v1:".getBytes(StandardCharsets.UTF_8);
    private static final byte[] REVOKE_SECRET_DOMAIN_PREFIX =
            "humanchain:revoke-secret:v1:".getBytes(StandardCharsets.UTF_8);
    private static final String AUTH_KEY_ALGORITHM = "Ed25519";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final byte[] secret;
    private final String commitment;
    private final Map<String, KeyPair> appKeyPairs = new HashMap<>();
    private SignedCredential credential;
    private boolean destroyed;

    private UserWallet(byte[] secret, SignedCredential credential) {
        if (secret == null || secret.length < SECRET_LENGTH_BYTES) {
            throw new IllegalArgumentException(
                    "Secret must be at least " + SECRET_LENGTH_BYTES + " bytes.");
        }
        this.secret = Arrays.copyOf(secret, secret.length);
        this.commitment = computeCommitment(this.secret);
        if (credential != null) {
            if (!Hashing.constantTimeEquals(this.commitment, credential.payload())) {
                Arrays.fill(this.secret, (byte) 0);
                throw new IllegalArgumentException(
                        "Stored credential payload does not match the wallet commitment.");
            }
            this.credential = credential;
        }
    }

    /**
     * Generates a new wallet with a cryptographically random 256-bit secret using {@link SecureRandom}.
     */
    public static UserWallet generate() {
        return generate(SECURE_RANDOM);
    }

    /**
     * Generates a new wallet with a cryptographically random 256-bit secret using the given {@link SecureRandom}.
     */
    public static UserWallet generate(SecureRandom secureRandom) {
        Objects.requireNonNull(secureRandom, "secureRandom");
        byte[] generatedSecret = new byte[SECRET_LENGTH_BYTES];
        try {
            secureRandom.nextBytes(generatedSecret);
            return new UserWallet(generatedSecret, null);
        } finally {
            Arrays.fill(generatedSecret, (byte) 0);
        }
    }

    static UserWallet restoreFromStorage(byte[] secret, SignedCredential credential) {
        return new UserWallet(secret, credential);
    }

    /**
     * Computes {@code H(secret)} using SHA-256 with a domain-separation prefix.
     */
    public static String computeCommitment(byte[] secret) {
        Objects.requireNonNull(secret, "secret");
        if (secret.length < SECRET_LENGTH_BYTES) {
            throw new IllegalArgumentException(
                    "Secret must be at least " + SECRET_LENGTH_BYTES + " bytes.");
        }
        byte[] input = new byte[COMMITMENT_DOMAIN_PREFIX.length + secret.length];
        try {
            System.arraycopy(COMMITMENT_DOMAIN_PREFIX, 0, input, 0, COMMITMENT_DOMAIN_PREFIX.length);
            System.arraycopy(secret, 0, input, COMMITMENT_DOMAIN_PREFIX.length, secret.length);
            return HexFormat.of().formatHex(Hashing.sha256Bytes(input));
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Returns the public commitment {@code H(secret)} (safe to publish on-chain).
     */
    public String getCommitment() {
        return commitment;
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
     * The raw secret never leaves the wallet.
     */
    public void registerOn(Blockchain blockchain) {
        ensureActive();
        Objects.requireNonNull(blockchain, "blockchain");
        if (credential == null) {
            throw new IllegalStateException("Wallet does not hold a signed credential yet.");
        }
        blockchain.registerCommitment(commitment, credential);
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
        return appKeyPairs.computeIfAbsent(appId, ignored -> generateEd25519KeyPair()).getPublic();
    }

    /**
     * Builds a public {@link RegistrationRequest} for an application containing the commitment,
     * its Merkle inclusion proof from the blockchain, the app-scoped nullifier,
     * and the app-scoped Ed25519 public key.
     */
    public RegistrationRequest createRegistrationRequest(String appId, Blockchain blockchain) {
        ensureActive();
        validateAppId(appId);
        Objects.requireNonNull(blockchain, "blockchain");
        MerkleInclusionProof proof = blockchain.generateInclusionProof(commitment)
                .orElseThrow(() -> new MembershipProofException(
                        "Commitment is not yet mined in the blockchain."));
        String nullifier = generateNullifier(appId);
        PublicKey authPublicKey = getOrCreateAppPublicKey(appId);
        return new RegistrationRequest(commitment, proof, nullifier, authPublicKey);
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
        try {
            Signature signer = Signature.getInstance(AUTH_KEY_ALGORITHM);
            signer.initSign(keyPair.getPrivate(), SECURE_RANDOM);
            signer.update(AuthChallenge.canonicalBytes(
                    challenge.appId(), challenge.nullifier(), challenge.nonce()));
            byte[] signature = signer.sign();
            return new AuthResponse(
                    challenge.appId(), challenge.nullifier(), challenge.nonce(), signature);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign authentication challenge.", e);
        }
    }

    /**
     * Returns the public revocation commitment hash derived from a domain-separated revocation
     * sub-secret so this wallet can later revoke itself anonymously without exposing {@code secret}
     * or contacting the issuer.
     */
    public String getRevocationHash() {
        ensureActive();
        byte[] revocationSecret = deriveRevocationSecret();
        try {
            return RevocationRegistry.computeRevocationHash(revocationSecret);
        } finally {
            Arrays.fill(revocationSecret, (byte) 0);
        }
    }

    /**
     * Anonymously revokes this wallet's commitment in the given {@link RevocationRegistry}.
     * Reveals only the domain-separated revocation sub-secret — never the main wallet secret.
     */
    public boolean revokeOn(RevocationRegistry registry) {
        ensureActive();
        Objects.requireNonNull(registry, "registry");
        byte[] revocationSecret = deriveRevocationSecret();
        try {
            return registry.revoke(commitment, revocationSecret);
        } finally {
            Arrays.fill(revocationSecret, (byte) 0);
        }
    }

    private byte[] deriveRevocationSecret() {
        byte[] input = new byte[REVOKE_SECRET_DOMAIN_PREFIX.length + secret.length];
        try {
            System.arraycopy(REVOKE_SECRET_DOMAIN_PREFIX, 0, input, 0, REVOKE_SECRET_DOMAIN_PREFIX.length);
            System.arraycopy(secret, 0, input, REVOKE_SECRET_DOMAIN_PREFIX.length, secret.length);
            return Hashing.sha256Bytes(input);
        } finally {
            Arrays.fill(input, (byte) 0);
        }
    }

    /**
     * Zeroes out the in-memory secret bytes so sensitive material is no longer retained.
     */
    public void destroy() {
        Arrays.fill(secret, (byte) 0);
        appKeyPairs.clear();
        credential = null;
        destroyed = true;
    }

    private static KeyPair generateEd25519KeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(AUTH_KEY_ALGORITHM);
            kpg.initialize(255, SECURE_RANDOM);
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

    public boolean isDestroyed() {
        return destroyed;
    }

    byte[] copySecretForStorage() {
        ensureActive();
        return Arrays.copyOf(secret, secret.length);
    }

    private void ensureActive() {
        if (destroyed) {
            throw new IllegalStateException("Wallet secret has been destroyed.");
        }
    }

    @Override
    public String toString() {
        return "UserWallet{commitment=" + commitment.substring(0, 12) + "..., hasCredential="
                + (credential != null) + ", destroyed=" + destroyed + "}";
    }
}
