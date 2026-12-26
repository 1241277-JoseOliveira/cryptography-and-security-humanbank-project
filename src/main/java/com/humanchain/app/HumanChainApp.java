package com.humanchain.app;

import com.humanchain.chain.Blockchain;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.util.CommitmentFormat;
import com.humanchain.util.Hashing;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Clock;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Verifier application accepting only unique, blockchain-registered humans who prove ownership
 * of their commitment via an Ed25519 identity signature over a single-use registration nonce.
 *
 * <p><strong>Cross-App Unlinkability:</strong> Nullifiers and authentication key pairs are distinct
 * per application. Because the commitment is disclosed during membership proof verification, two
 * colluding applications sharing logs can correlate users through {@code commitment}. The natural
 * next step to close this gap is a zero-knowledge proof protocol such as Semaphore (see
 * {@code docs/ADVANCED_TOPICS.md}).
 */
public class HumanChainApp {

    public static final int NONCE_LENGTH_BYTES = 32;
    public static final long DEFAULT_CHALLENGE_TTL_MILLIS = 60_000L;
    private static final String AUTH_SIGNATURE_ALGORITHM = "Ed25519";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final String appId;
    private final Blockchain blockchain;
    private final RevocationRegistry revocationRegistry;
    private final Clock clock;
    private final long challengeTtlMillis;

    private final Map<String, RegisteredAccount> accountsByNullifier = new HashMap<>();
    private final Set<String> registeredCommitments = new HashSet<>();
    private final Map<String, RegistrationChallenge> pendingRegistrationChallenges = new HashMap<>();
    private final Map<String, AuthChallenge> pendingChallenges = new HashMap<>();

    public HumanChainApp(String appId, Blockchain blockchain) {
        this(appId, blockchain, Clock.systemUTC(), DEFAULT_CHALLENGE_TTL_MILLIS, null);
    }

    public HumanChainApp(String appId, Blockchain blockchain, Clock clock, long challengeTtlMillis) {
        this(appId, blockchain, clock, challengeTtlMillis, null);
    }

    public HumanChainApp(
            String appId,
            Blockchain blockchain,
            Clock clock,
            long challengeTtlMillis,
            RevocationRegistry revocationRegistry) {
        if (appId == null || appId.isBlank()) {
            throw new IllegalArgumentException("appId cannot be null or blank.");
        }
        if (challengeTtlMillis <= 0) {
            throw new IllegalArgumentException("challengeTtlMillis must be positive.");
        }
        this.appId = appId;
        this.blockchain = Objects.requireNonNull(blockchain, "blockchain");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.challengeTtlMillis = challengeTtlMillis;
        this.revocationRegistry = revocationRegistry;
    }

    /**
     * Issues a fresh, single-use random registration challenge nonce bound to this application.
     */
    public RegistrationChallenge createRegistrationChallenge() {
        byte[] nonce = new byte[NONCE_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(nonce);
        long expiresAt = clock.millis() + challengeTtlMillis;
        RegistrationChallenge challenge = new RegistrationChallenge(appId, nonce, expiresAt);
        pendingRegistrationChallenges.put(challenge.nonceHex(), challenge);
        return challenge;
    }

    /**
     * Registers a human account after verifying:
     * <ol>
     *   <li>a fresh, single-use registration nonce issued by this application;</li>
     *   <li>recomputed v2 commitment equality from {@code identityPublicKey} and {@code revocationHash};</li>
     *   <li>proof of possession via the identity Ed25519 signature;</li>
     *   <li>Merkle membership against a published blockchain root;</li>
     *   <li>non-revoked status (if a revocation registry is configured);</li>
     *   <li>uniqueness of both {@code nullifier} and {@code commitment} inside this application.</li>
     * </ol>
     */
    public RegisteredAccount register(RegistrationRequest request) {
        Objects.requireNonNull(request, "request");
        if (request.commitment().isBlank()) {
            throw new MembershipProofException("Commitment cannot be blank.");
        }
        if (request.nullifier().isBlank()) {
            throw new IllegalArgumentException("Nullifier cannot be blank.");
        }
        if (request.revocationHash().isBlank()) {
            throw new MembershipProofException("Revocation hash cannot be blank.");
        }
        validateEd25519PublicKey(request.authPublicKey(), "Authentication");
        validateEd25519PublicKey(request.identityPublicKey(), "Identity");

        // Consume single-use registration nonce
        RegistrationChallenge challenge =
                pendingRegistrationChallenges.remove(request.registrationNonceHex());
        if (challenge == null
                || !appId.equals(challenge.appId())
                || clock.millis() > challenge.expiresAtEpochMs()
                || !Hashing.constantTimeEquals(challenge.nonce(), request.registrationNonce())) {
            throw new MembershipProofException(
                    "Invalid, expired, or replayed registration nonce.");
        }

        // Recompute commitment from identity key and revocation hash
        String expectedCommitment = CommitmentFormat.computeCommitment(
                request.identityPublicKey(), request.revocationHash());
        if (!Hashing.constantTimeEquals(expectedCommitment, request.commitment())) {
            throw new MembershipProofException(
                    "Submitted commitment does not match identity public key and revocation hash.");
        }

        // Verify proof of possession signed by the identity private key
        byte[] registrationBytes = CommitmentFormat.canonicalRegistrationBytes(
                appId,
                challenge.nonce(),
                request.nullifier(),
                request.authPublicKey(),
                request.revocationHash());
        if (!verifyEd25519(request.identityPublicKey(), registrationBytes, request.ownershipSignature())) {
            throw new MembershipProofException(
                    "Invalid ownership signature: requester did not prove possession of the commitment.");
        }

        // Verify Merkle inclusion against published blockchain root
        if (!blockchain.verifyInclusionProof(request.commitment(), request.inclusionProof())) {
            throw new MembershipProofException(
                    "Invalid Merkle inclusion proof against the published blockchain root.");
        }

        // Enforce revocation status
        if (revocationRegistry != null && revocationRegistry.isRevoked(request.commitment())) {
            throw new MembershipProofException(
                    "Commitment has been revoked and cannot register in '" + appId + "'.");
        }

        // Enforce one account per human inside this application
        if (accountsByNullifier.containsKey(request.nullifier())) {
            throw new DuplicateNullifierException(
                    "An account with this nullifier is already registered in app '" + appId + "'.");
        }
        if (registeredCommitments.contains(request.commitment())) {
            throw new DuplicateNullifierException(
                    "This commitment is already registered in app '" + appId + "'.");
        }

        RegisteredAccount account = new RegisteredAccount(
                request.nullifier(),
                request.commitment(),
                request.authPublicKey(),
                clock.millis());
        accountsByNullifier.put(account.nullifier(), account);
        registeredCommitments.add(account.commitment());
        return account;
    }

    /**
     * Issues a fresh, single-use random challenge nonce for a registered account.
     */
    public AuthChallenge createChallenge(String nullifier) {
        RegisteredAccount account = nullifier == null ? null : accountsByNullifier.get(nullifier);
        if (account == null) {
            throw new IllegalArgumentException(
                    "Unknown nullifier for application '" + appId + "'.");
        }
        if (revocationRegistry != null && revocationRegistry.isRevoked(account.commitment())) {
            throw new IllegalStateException(
                    "Account credential has been revoked for application '" + appId + "'.");
        }
        byte[] nonce = new byte[NONCE_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(nonce);
        long expiresAt = clock.millis() + challengeTtlMillis;
        AuthChallenge challenge = new AuthChallenge(appId, nullifier, nonce, expiresAt);
        pendingChallenges.put(challenge.nonceHex(), challenge);
        return challenge;
    }

    /**
     * Verifies a signed challenge response and consumes its nonce so it cannot be replayed.
     */
    public boolean verifyChallengeResponse(AuthResponse response) {
        if (response == null || !appId.equals(response.appId())) {
            return false;
        }
        RegisteredAccount account = accountsByNullifier.get(response.nullifier());
        if (account == null) {
            return false;
        }
        if (revocationRegistry != null && revocationRegistry.isRevoked(account.commitment())) {
            return false;
        }

        AuthChallenge challenge = pendingChallenges.remove(response.nonceHex());
        if (challenge == null) {
            return false;
        }
        if (clock.millis() > challenge.expiresAtEpochMs()) {
            return false;
        }
        if (!Hashing.constantTimeEquals(challenge.nullifier(), response.nullifier())
                || !Hashing.constantTimeEquals(challenge.nonce(), response.nonce())
                || !appId.equals(challenge.appId())) {
            return false;
        }

        return verifyEd25519(
                account.authPublicKey(),
                AuthChallenge.canonicalBytes(challenge.appId(), challenge.nullifier(), challenge.nonce()),
                response.signature());
    }

    public String getAppId() {
        return appId;
    }

    public boolean isRegistered(String nullifier) {
        return nullifier != null && accountsByNullifier.containsKey(nullifier);
    }

    /** Returns whether an authenticated account still has a non-revoked registered credential. */
    public boolean isAccountActive(String nullifier) {
        RegisteredAccount account = nullifier == null ? null : accountsByNullifier.get(nullifier);
        return account != null && (revocationRegistry == null || !revocationRegistry.isRevoked(account.commitment()));
    }

    public Optional<RegisteredAccount> getAccount(String nullifier) {
        return Optional.ofNullable(accountsByNullifier.get(nullifier));
    }

    public int accountCount() {
        return accountsByNullifier.size();
    }

    /** Restores a previously persisted application account after validating its key encoding. */
    public void restoreAccount(String nullifier, String commitment, byte[] encodedKey, long registeredAt) {
        try {
            PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encodedKey));
            validateEd25519PublicKey(key, "Authentication");
            if (nullifier == null || nullifier.isBlank() || commitment == null || commitment.isBlank()
                    || accountsByNullifier.containsKey(nullifier) || registeredCommitments.contains(commitment)) {
                throw new IllegalArgumentException("Invalid or duplicate persisted account.");
            }
            RegisteredAccount account = new RegisteredAccount(nullifier, commitment, key, registeredAt);
            accountsByNullifier.put(nullifier, account);
            registeredCommitments.add(commitment);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException("Invalid persisted application key.", e);
        }
    }

    private static boolean verifyEd25519(PublicKey publicKey, byte[] message, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(AUTH_SIGNATURE_ALGORITHM);
            verifier.initVerify(publicKey);
            verifier.update(message);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static void validateEd25519PublicKey(PublicKey publicKey, String label) {
        if (!CommitmentFormat.isEd25519PublicKey(publicKey)) {
            throw new IllegalArgumentException(
                    label + " public key must be Ed25519 (found: " + publicKey.getAlgorithm() + ").");
        }
    }
}
