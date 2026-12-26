package com.humanchain.wallet;

import com.humanchain.app.AuthChallenge;
import com.humanchain.app.AuthResponse;
import com.humanchain.app.HumanChainApp;
import com.humanchain.app.RegistrationRequest;
import com.humanchain.chain.Blockchain;
import com.humanchain.issuer.CredentialIssuer;
import com.humanchain.issuer.CredentialVerifier;
import com.humanchain.issuer.DocumentRegistry;
import com.humanchain.issuer.RsaBlindSignature;
import com.humanchain.issuer.SignedCredential;
import com.humanchain.issuer.SimulatedDocument;
import com.humanchain.util.CommitmentFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WalletAndStorageTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 1);
    private static final Clock FIXED_CLOCK = Clock.fixed(
            Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

    @TempDir
    Path tempDir;

    @Test
    void generatedWalletsProduceUniqueSecretsAndValidV2Commitments() {
        Set<String> commitments = new HashSet<>();
        for (int i = 0; i < 20; i++) {
            UserWallet wallet = UserWallet.generate(new SecureRandom());
            String commitment = wallet.getCommitment();
            assertEquals(64, commitment.length());
            assertTrue(commitment.matches("[0-9a-f]{64}"));
            assertTrue(commitments.add(commitment));
            assertTrue(wallet.getCredential().isEmpty());

            String recomputed = CommitmentFormat.computeCommitment(
                    wallet.getIdentityPublicKey(), wallet.getRevocationHash());
            assertEquals(commitment, recomputed);

            byte[] secret = wallet.copySecretForStorage();
            assertEquals(UserWallet.SECRET_LENGTH_BYTES, secret.length);
            assertFalse(wallet.toString().contains(HexFormat.of().formatHex(secret)));
        }
    }

    @Test
    void walletBindsBlindCredentialToItsCommitmentAndRejectsMismatch() {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-201", TODAY.plusYears(2));
        SimulatedDocument bob = new SimulatedDocument("Bob Fictional", "PT-SIM-202", TODAY.plusYears(2));
        registry.registerDocument(alice);
        registry.registerDocument(bob);
        CredentialIssuer issuer = new CredentialIssuer(registry, FIXED_CLOCK);

        UserWallet aliceWallet = UserWallet.generate();
        UserWallet bobWallet = UserWallet.generate();

        RsaBlindSignature.BlindedRequest reqAlice = aliceWallet.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSigAlice = issuer.issueBlindCredential(alice, reqAlice.blindedMessage());
        SignedCredential credAlice = aliceWallet.receiveBlindSignature(
                blindSigAlice, reqAlice, issuer.getPublicKey());

        assertTrue(CredentialVerifier.verify(credAlice, issuer.getPublicKey()));
        assertEquals(aliceWallet.getCommitment(), credAlice.payload());
        assertTrue(aliceWallet.getCredential().isPresent());

        assertThrows(IllegalArgumentException.class, () -> bobWallet.setCredential(credAlice));
    }

    @Test
    void destroyedWalletZeroesSecretAndBlocksOperations() {
        UserWallet wallet = UserWallet.generate();
        wallet.destroy();
        assertTrue(wallet.isDestroyed());
        assertThrows(IllegalStateException.class, wallet::copySecretForStorage);
        assertThrows(IllegalStateException.class, wallet::getCredential);
        assertThrows(IllegalStateException.class, () -> wallet.saveEncrypted(
                tempDir.resolve("destroyed.wallet"), "strong-pass".toCharArray()));
    }

    @Test
    void encryptedWalletPersistsSecretIdentityKeyCredentialAndPerAppKeysAcrossReopen() throws Exception {
        DocumentRegistry registry = new DocumentRegistry();
        SimulatedDocument alice = new SimulatedDocument("Alice Fictional", "PT-SIM-301", TODAY.plusYears(2));
        registry.registerDocument(alice);
        CredentialIssuer issuer = new CredentialIssuer(registry, FIXED_CLOCK);
        Blockchain chain = new Blockchain(1, issuer.getPublicKey());

        UserWallet original = UserWallet.generate();
        RsaBlindSignature.BlindedRequest req = original.createBlindedRequest(issuer.getPublicKey());
        BigInteger blindSig = issuer.issueBlindCredential(alice, req.blindedMessage());
        SignedCredential cred = original.receiveBlindSignature(blindSig, req, issuer.getPublicKey());
        original.registerOn(chain);
        chain.mineBlock();

        // Register on an app before saving & closing the wallet
        HumanChainApp forum = new HumanChainApp("forum-app", chain, FIXED_CLOCK, 60_000L);
        RegistrationRequest regReq = original.createRegistrationRequest(
                forum.createRegistrationChallenge(), chain);
        forum.register(regReq);

        byte[] rawSecret = original.copySecretForStorage();
        String expectedCommitment = original.getCommitment();
        String expectedNullifier = original.generateNullifier("forum-app");

        Path walletFile = tempDir.resolve("alice.wallet");
        char[] password = "correct-horse-battery-staple".toCharArray();
        original.saveEncrypted(walletFile, password);
        original.destroy();

        String fileContent = Files.readString(walletFile, StandardCharsets.UTF_8);
        assertTrue(fileContent.startsWith(WalletStorage.MAGIC_HEADER));
        assertTrue(fileContent.contains("kdf=" + WalletStorage.KDF_ALGORITHM));
        assertTrue(fileContent.contains("iterations=" + WalletStorage.DEFAULT_ITERATIONS));
        assertFalse(fileContent.contains(HexFormat.of().formatHex(rawSecret)));
        assertFalse(fileContent.contains(Base64.getEncoder().encodeToString(rawSecret)));
        assertFalse(fileContent.contains(expectedCommitment));
        assertFalse(fileContent.contains(cred.signatureHex()));

        // Reopen wallet from encrypted file and verify login still succeeds with persisted Ed25519 keys
        UserWallet restored = UserWallet.loadEncrypted(walletFile, password);
        assertEquals(expectedCommitment, restored.getCommitment());
        assertEquals(expectedNullifier, restored.generateNullifier("forum-app"));
        assertEquals(HexFormat.of().formatHex(rawSecret),
                HexFormat.of().formatHex(restored.copySecretForStorage()));
        assertTrue(restored.getCredential().isPresent());
        assertEquals(cred.signature(), restored.getCredential().get().signature());
        assertTrue(CredentialVerifier.verify(restored.getCredential().get(), issuer.getPublicKey()));

        AuthChallenge loginChallenge = forum.createChallenge(expectedNullifier);
        AuthResponse loginResponse = restored.signChallenge(loginChallenge);
        assertTrue(forum.verifyChallengeResponse(loginResponse));

        restored.destroy();
    }

    @Test
    void savingTwiceProducesDistinctSaltIvAndCiphertext() {
        UserWallet wallet = UserWallet.generate();
        char[] password = "same-password-123".toCharArray();

        String first = WalletStorage.encrypt(wallet, password, WalletStorage.MIN_ITERATIONS);
        String second = WalletStorage.encrypt(wallet, password, WalletStorage.MIN_ITERATIONS);

        assertNotEquals(first, second);
    }

    @Test
    void wrongPasswordOrTamperedFileFailsDecryption() {
        UserWallet wallet = UserWallet.generate();
        char[] rightPass = "my-secret-pass".toCharArray();
        char[] wrongPass = "wrong-pass".toCharArray();

        String encrypted = WalletStorage.encrypt(wallet, rightPass, WalletStorage.MIN_ITERATIONS);

        assertThrows(WalletStorageException.class, () -> WalletStorage.decrypt(encrypted, wrongPass));

        // Tamper ciphertext byte
        int ctPos = encrypted.indexOf("ciphertext=") + "ciphertext=".length();
        char flipped = encrypted.charAt(ctPos) == 'A' ? 'B' : 'A';
        String tamperedCiphertext = encrypted.substring(0, ctPos) + flipped + encrypted.substring(ctPos + 1);
        assertThrows(WalletStorageException.class, () -> WalletStorage.decrypt(tamperedCiphertext, rightPass));

        // Tamper authenticated metadata (iterations)
        String tamperedHeader = encrypted.replace(
                "iterations=" + WalletStorage.MIN_ITERATIONS,
                "iterations=" + (WalletStorage.MIN_ITERATIONS + 1));
        assertThrows(WalletStorageException.class, () -> WalletStorage.decrypt(tamperedHeader, rightPass));

        // Tamper salt
        int saltPos = encrypted.indexOf("salt=") + "salt=".length();
        char flippedSalt = encrypted.charAt(saltPos) == 'A' ? 'B' : 'A';
        String tamperedSalt = encrypted.substring(0, saltPos) + flippedSalt + encrypted.substring(saltPos + 1);
        assertThrows(WalletStorageException.class, () -> WalletStorage.decrypt(tamperedSalt, rightPass));
    }

    @Test
    void invalidPasswordsIterationsAndCorruptFormatsAreRejected() {
        UserWallet wallet = UserWallet.generate();
        assertThrows(IllegalArgumentException.class, () -> WalletStorage.encrypt(wallet, new char[0], WalletStorage.MIN_ITERATIONS));
        assertThrows(IllegalArgumentException.class, () -> WalletStorage.encrypt(wallet, null, WalletStorage.MIN_ITERATIONS));
        assertThrows(IllegalArgumentException.class, () -> WalletStorage.encrypt(wallet, "pass".toCharArray(), 500));
        assertThrows(WalletStorageException.class, () -> WalletStorage.decrypt("not-a-wallet-file", "pass".toCharArray()));
    }
}
