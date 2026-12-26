package com.humanchain.wallet;

import com.humanchain.issuer.SignedCredential;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Encrypts and decrypts a {@link UserWallet} using a password-derived AES-256-GCM key.
 *
 * <p>Format {@code HUMANCHAIN-WALLET-V2} persists the master secret, Ed25519 identity key pair,
 * optional issuer credential, and all per-application Ed25519 authentication key pairs so a user
 * can close, reopen, and authenticate seamlessly across restarts.
 */
public final class WalletStorage {

    public static final String MAGIC_HEADER = "HUMANCHAIN-WALLET-V2";
    public static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
    public static final int DEFAULT_ITERATIONS = 210_000;
    public static final int MIN_ITERATIONS = 10_000;
    public static final int SALT_LENGTH_BYTES = 16;
    public static final int IV_LENGTH_BYTES = 12;
    public static final int AES_KEY_LENGTH_BITS = 256;
    public static final int GCM_TAG_LENGTH_BITS = 128;

    private static final String KEY_ALGORITHM = "Ed25519";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private WalletStorage() {}

    public static void save(UserWallet wallet, Path path, char[] password) {
        save(wallet, path, password, DEFAULT_ITERATIONS);
    }

    public static void save(UserWallet wallet, Path path, char[] password, int iterations) {
        Objects.requireNonNull(path, "path");
        String serialized = encrypt(wallet, password, iterations);
        try {
            Path parent = path.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(path, serialized, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new WalletStorageException("Failed to write encrypted wallet file: " + path, e);
        }
    }

    public static UserWallet load(Path path, char[] password) {
        Objects.requireNonNull(path, "path");
        try {
            String serialized = Files.readString(path, StandardCharsets.UTF_8);
            return decrypt(serialized, password);
        } catch (IOException e) {
            throw new WalletStorageException("Failed to read encrypted wallet file: " + path, e);
        }
    }

    public static String encrypt(UserWallet wallet, char[] password, int iterations) {
        Objects.requireNonNull(wallet, "wallet");
        validatePassword(password);
        if (iterations < MIN_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iterations must be at least " + MIN_ITERATIONS + ".");
        }

        byte[] salt = new byte[SALT_LENGTH_BYTES];
        byte[] iv = new byte[IV_LENGTH_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        SECURE_RANDOM.nextBytes(iv);

        byte[] keyBytes = null;
        byte[] plaintext = null;
        try {
            keyBytes = deriveKey(password, salt, iterations);
            plaintext = serializePayload(wallet);

            String saltB64 = Base64.getEncoder().encodeToString(salt);
            String ivB64 = Base64.getEncoder().encodeToString(iv);
            String aadText = buildAad(iterations, saltB64, ivB64);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));
            cipher.updateAAD(aadText.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext);

            String ciphertextB64 = Base64.getEncoder().encodeToString(ciphertext);
            return aadText + "ciphertext=" + ciphertextB64 + "\n";
        } catch (GeneralSecurityException | IOException e) {
            throw new WalletStorageException("Failed to encrypt wallet.", e);
        } finally {
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    public static UserWallet decrypt(String serialized, char[] password) {
        Objects.requireNonNull(serialized, "serialized");
        validatePassword(password);

        ParsedWalletFile parsed = parse(serialized);
        byte[] keyBytes = null;
        byte[] plaintext = null;
        try {
            keyBytes = deriveKey(password, parsed.salt(), parsed.iterations());

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, parsed.iv()));
            cipher.updateAAD(parsed.aadText().getBytes(StandardCharsets.UTF_8));
            plaintext = cipher.doFinal(parsed.ciphertext());

            return deserializePayload(plaintext);
        } catch (GeneralSecurityException e) {
            throw new WalletStorageException(
                    "Failed to decrypt wallet: incorrect password or tampered file.", e);
        } catch (IOException | IllegalArgumentException e) {
            throw new WalletStorageException("Decrypted wallet payload is corrupted.", e);
        } finally {
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    private static byte[] deriveKey(char[] password, byte[] salt, int iterations)
            throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, AES_KEY_LENGTH_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static String buildAad(int iterations, String saltB64, String ivB64) {
        return MAGIC_HEADER + "\n"
                + "kdf=" + KDF_ALGORITHM + "\n"
                + "iterations=" + iterations + "\n"
                + "salt=" + saltB64 + "\n"
                + "iv=" + ivB64 + "\n";
    }

    private static byte[] serializePayload(UserWallet wallet) throws IOException {
        byte[] secret = wallet.copySecretForStorage();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            writeBytes(dos, secret);
            writeKeyPair(dos, wallet.getIdentityKeyPairForStorage());

            var optCred = wallet.getCredential();
            dos.writeBoolean(optCred.isPresent());
            if (optCred.isPresent()) {
                SignedCredential cred = optCred.get();
                writeBytes(dos, cred.payload().getBytes(StandardCharsets.UTF_8));
                writeBytes(dos, cred.signatureHex().getBytes(StandardCharsets.UTF_8));
            }

            Map<String, KeyPair> appKeys = wallet.getAppKeyPairsForStorage();
            dos.writeInt(appKeys.size());
            for (Map.Entry<String, KeyPair> entry : appKeys.entrySet()) {
                writeBytes(dos, entry.getKey().getBytes(StandardCharsets.UTF_8));
                writeKeyPair(dos, entry.getValue());
            }

            dos.flush();
            return baos.toByteArray();
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    private static UserWallet deserializePayload(byte[] plaintext)
            throws IOException, GeneralSecurityException {
        KeyFactory keyFactory = KeyFactory.getInstance(KEY_ALGORITHM);
        try (DataInputStream dis = new DataInputStream(new ByteArrayInputStream(plaintext))) {
            byte[] secret = readBytes(dis, UserWallet.SECRET_LENGTH_BYTES, 1024, "secret");
            try {
                KeyPair identityKeyPair = readKeyPair(dis, keyFactory);

                SignedCredential credential = null;
                boolean hasCredential = dis.readBoolean();
                if (hasCredential) {
                    String payload = new String(readBytes(dis, 1, 4096, "credential payload"), StandardCharsets.UTF_8);
                    String sigHex = new String(readBytes(dis, 1, 4096, "credential signature"), StandardCharsets.UTF_8);
                    credential = new SignedCredential(payload, new BigInteger(sigHex, 16));
                }

                int appKeyCount = dis.readInt();
                if (appKeyCount < 0 || appKeyCount > 10_000) {
                    throw new WalletStorageException("Invalid application key count in wallet payload.");
                }
                Map<String, KeyPair> appKeys = new LinkedHashMap<>();
                for (int i = 0; i < appKeyCount; i++) {
                    String appId = new String(readBytes(dis, 1, 1024, "appId"), StandardCharsets.UTF_8);
                    KeyPair appKeyPair = readKeyPair(dis, keyFactory);
                    appKeys.put(appId, appKeyPair);
                }

                if (dis.read() != -1) {
                    throw new WalletStorageException("Unexpected trailing bytes in wallet payload.");
                }
                return UserWallet.restoreFromStorage(secret, identityKeyPair, credential, appKeys);
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        }
    }

    private static void writeKeyPair(DataOutputStream dos, KeyPair keyPair) throws IOException {
        byte[] pubEncoded = keyPair.getPublic().getEncoded();
        byte[] privEncoded = keyPair.getPrivate().getEncoded();
        try {
            writeBytes(dos, pubEncoded);
            writeBytes(dos, privEncoded);
        } finally {
            Arrays.fill(privEncoded, (byte) 0);
        }
    }

    private static KeyPair readKeyPair(DataInputStream dis, KeyFactory keyFactory)
            throws IOException, GeneralSecurityException {
        byte[] pubEncoded = readBytes(dis, 1, 4096, "public key");
        byte[] privEncoded = readBytes(dis, 1, 4096, "private key");
        try {
            PublicKey pub = keyFactory.generatePublic(new X509EncodedKeySpec(pubEncoded));
            PrivateKey priv = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privEncoded));
            return new KeyPair(pub, priv);
        } finally {
            Arrays.fill(privEncoded, (byte) 0);
        }
    }

    private static void writeBytes(DataOutputStream dos, byte[] data) throws IOException {
        dos.writeInt(data.length);
        dos.write(data);
    }

    private static byte[] readBytes(DataInputStream dis, int minLen, int maxLen, String label)
            throws IOException {
        int len = dis.readInt();
        if (len < minLen || len > maxLen) {
            throw new WalletStorageException("Invalid " + label + " length in wallet payload.");
        }
        byte[] data = new byte[len];
        dis.readFully(data);
        return data;
    }

    private static ParsedWalletFile parse(String serialized) {
        String normalized = serialized.replace("\r\n", "\n");
        String[] lines = normalized.split("\n");
        if (lines.length < 6 || !MAGIC_HEADER.equals(lines[0])) {
            throw new WalletStorageException("Invalid wallet file header or format.");
        }

        Map<String, String> fields = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                throw new WalletStorageException("Malformed line in wallet file.");
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1);
            if (fields.put(key, value) != null) {
                throw new WalletStorageException("Duplicate field in wallet file: " + key);
            }
        }

        String kdf = requireField(fields, "kdf");
        if (!KDF_ALGORITHM.equals(kdf)) {
            throw new WalletStorageException("Unsupported KDF algorithm: " + kdf);
        }

        int iterations;
        try {
            iterations = Integer.parseInt(requireField(fields, "iterations"));
        } catch (NumberFormatException e) {
            throw new WalletStorageException("Invalid PBKDF2 iteration count.", e);
        }
        if (iterations < MIN_ITERATIONS) {
            throw new WalletStorageException("PBKDF2 iteration count is below minimum.");
        }

        String saltB64 = requireField(fields, "salt");
        String ivB64 = requireField(fields, "iv");
        String ciphertextB64 = requireField(fields, "ciphertext");

        byte[] salt = decodeBase64(saltB64, "salt");
        byte[] iv = decodeBase64(ivB64, "iv");
        byte[] ciphertext = decodeBase64(ciphertextB64, "ciphertext");

        if (salt.length != SALT_LENGTH_BYTES) {
            throw new WalletStorageException("Invalid salt length.");
        }
        if (iv.length != IV_LENGTH_BYTES) {
            throw new WalletStorageException("Invalid IV length.");
        }
        if (ciphertext.length < GCM_TAG_LENGTH_BITS / 8) {
            throw new WalletStorageException("Ciphertext is too short.");
        }

        String aadText = buildAad(iterations, saltB64, ivB64);
        return new ParsedWalletFile(iterations, salt, iv, ciphertext, aadText);
    }

    private static String requireField(Map<String, String> fields, String name) {
        String value = fields.get(name);
        if (value == null || value.isEmpty()) {
            throw new WalletStorageException("Missing required wallet field: " + name);
        }
        return value;
    }

    private static byte[] decodeBase64(String value, String fieldName) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new WalletStorageException("Invalid Base64 value for field: " + fieldName, e);
        }
    }

    private static void validatePassword(char[] password) {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Password cannot be null or empty.");
        }
    }

    private record ParsedWalletFile(
            int iterations,
            byte[] salt,
            byte[] iv,
            byte[] ciphertext,
            String aadText) {}
}
