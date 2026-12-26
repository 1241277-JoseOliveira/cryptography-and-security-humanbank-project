package com.humanchain.app;

import com.humanchain.chain.Blockchain;
import com.humanchain.chain.RevocationRegistry;
import com.humanchain.util.Hashing;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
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
 * Verifier application accepting only unique, blockchain-registered humans.
 *
 * <p><strong>Privacy &amp; Non-ZK Limitation:</strong> Because full zero-knowledge proofs
 * (e.g. Semaphore; see {@code docs/ADVANCED_TOPICS.md}) are not implemented, {@link #register(RegistrationRequest)}
 * verifies the Merkle inclusion proof directly against the submitted {@code commitment}. Consequently,
 * two <em>colluding</em> applications that share commitments could still correlate the same human
 * even though nullifiers and Ed25519 public keys are distinct and unlinkable per application.
 * In addition, without ZK the application enforces uniqueness on both {@code nullifier} and
 * {@code commitment} locally so a user cannot submit a fabricated nullifier with an already-used
 * commitment in the same application.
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
     * Registers a human account after verifying Merkle membership against a published block root
     * and ensuring one account per nullifier/commitment in this application.
     */
    public RegisteredAccount register(RegistrationRequest request) {
        Objects.requireNonNull(request, "request");
        if (request.commitment().isBlank()) {
            throw new MembershipProofException("Commitment cannot be blank.");
        }
        if (request.nullifier().isBlank()) {
            throw new IllegalArgumentException("Nullifier cannot be blank.");
        }
        validateEd25519PublicKey(request.authPublicKey());

        if (!blockchain.verifyInclusionProof(request.commitment(), request.inclusionProof())) {
            throw new MembershipProofException(
                    "Invalid Merkle inclusion proof against the published blockchain root.");
        }
        if (revocationRegistry != null && revocationRegistry.isRevoked(request.commitment())) {
            throw new MembershipProofException(
                    "Commitment has been revoked and cannot register in '" + appId + "'.");
        }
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

        try {
            Signature verifier = Signature.getInstance(AUTH_SIGNATURE_ALGORITHM);
            verifier.initVerify(account.authPublicKey());
            verifier.update(AuthChallenge.canonicalBytes(
                    challenge.appId(), challenge.nullifier(), challenge.nonce()));
            return verifier.verify(response.signature());
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public String getAppId() {
        return appId;
    }

    public boolean isRegistered(String nullifier) {
        return nullifier != null && accountsByNullifier.containsKey(nullifier);
    }

    public Optional<RegisteredAccount> getAccount(String nullifier) {
        return Optional.ofNullable(accountsByNullifier.get(nullifier));
    }

    public int accountCount() {
        return accountsByNullifier.size();
    }

    private static void validateEd25519PublicKey(PublicKey publicKey) {
        String alg = publicKey.getAlgorithm();
        if (!"EdDSA".equalsIgnoreCase(alg) && !"Ed25519".equalsIgnoreCase(alg)) {
            throw new IllegalArgumentException(
                    "Authentication public key must be Ed25519 (found: " + alg + ").");
        }
    }
}
