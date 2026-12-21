package io.github.fahadbinhussain.sigil.bitwarden;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Bitwarden-compatible vault crypto, clean-room from the documented protocol
 * (docs/provider-bitwarden.md). Pure Java so it unit-tests on the JVM.
 * Private keys and master password never leave the provider process.
 */
public final class BwCrypto {
    private BwCrypto() {}

    public static final int KDF_PBKDF2 = 0;
    public static final int KDF_ARGON2ID = 1;

    /** Symmetric key pair: 32-byte encryption key + 32-byte MAC key. */
    public static final class SymmetricKey {
        public final byte[] enc;
        public final byte[] mac;

        public SymmetricKey(byte[] enc, byte[] mac) {
            if (enc.length != 32 || mac.length != 32) {
                throw new IllegalArgumentException(
                        "symmetric key halves must be 32 bytes, got "
                                + enc.length + "/" + mac.length);
            }
            this.enc = enc;
            this.mac = mac;
        }

        public static SymmetricKey from64(byte[] raw) {
            if (raw.length != 64) {
                throw new IllegalArgumentException(
                        "symmetric key must be 64 bytes, got " + raw.length);
            }
            return new SymmetricKey(
                    Arrays.copyOfRange(raw, 0, 32), Arrays.copyOfRange(raw, 32, 64));
        }

        public byte[] to64() {
            byte[] out = new byte[64];
            System.arraycopy(enc, 0, out, 0, 32);
            System.arraycopy(mac, 0, out, 32, 32);
            return out;
        }
    }

    public static final class KdfSettings {
        public final int type;
        public final int iterations;
        public final int memoryMiB;   // Argon2id only, 0 for PBKDF2
        public final int parallelism; // Argon2id only, 0 for PBKDF2

        public KdfSettings(int type, int iterations, int memoryMiB, int parallelism) {
            this.type = type;
            this.iterations = iterations;
            this.memoryMiB = memoryMiB;
            this.parallelism = parallelism;
        }
    }

    /** Server-supplied KDF params are untrusted: enforce bounds or refuse loudly. */
    public static void checkKdfBounds(KdfSettings kdf) {
        if (kdf.type == KDF_PBKDF2) {
            if (kdf.iterations < 5000 || kdf.iterations > 2_000_000) {
                throw new IllegalArgumentException(
                        "refusing PBKDF2 iterations outside 5000..2000000: " + kdf.iterations);
            }
        } else if (kdf.type == KDF_ARGON2ID) {
            if (kdf.iterations < 2 || kdf.iterations > 10
                    || kdf.memoryMiB < 16 || kdf.memoryMiB > 1024
                    || kdf.parallelism < 1 || kdf.parallelism > 16) {
                throw new IllegalArgumentException(
                        "refusing Argon2id params outside bounds: iterations=" + kdf.iterations
                                + " memoryMiB=" + kdf.memoryMiB
                                + " parallelism=" + kdf.parallelism);
            }
        } else {
            throw new IllegalArgumentException("unknown KDF type " + kdf.type);
        }
    }

    public static byte[] masterKey(String email, char[] password, KdfSettings kdf)
            throws Exception {
        checkKdfBounds(kdf);
        String salt = email.trim().toLowerCase();
        if (kdf.type == KDF_PBKDF2) {
            return pbkdf2(password, salt.getBytes(StandardCharsets.UTF_8), kdf.iterations);
        }
        byte[] argonSalt = MessageDigest.getInstance("SHA-256")
                .digest(salt.getBytes(StandardCharsets.UTF_8));
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(kdf.iterations)
                .withMemoryAsKB(kdf.memoryMiB * 1024)
                .withParallelism(kdf.parallelism)
                .withSalt(argonSalt)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        byte[] out = new byte[32];
        gen.generateBytes(password, out);
        return out;
    }

    /** Auth credential sent to server; the master password itself never is. */
    public static String masterPasswordHash(byte[] masterKey, char[] password) throws Exception {
        // PBKDF2(password, salt=masterKey, 1 iteration, 32) done via raw HMAC
        // because the salt is arbitrary bytes: U1 = HMAC-SHA256(passwordUtf8,
        // masterKey || INT32BE(1)).
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(
                new String(password).getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        mac.update(masterKey);
        byte[] hash = mac.doFinal(new byte[]{0, 0, 0, 1});
        return Base64.getEncoder().encodeToString(hash);
    }

    public static SymmetricKey stretchedKey(byte[] masterKey) throws Exception {
        return new SymmetricKey(
                hkdfExpand(masterKey, "enc".getBytes(StandardCharsets.UTF_8), 32),
                hkdfExpand(masterKey, "mac".getBytes(StandardCharsets.UTF_8), 32));
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int length) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] out = new byte[length];
        byte[] t = new byte[0];
        int done = 0;
        int counter = 1;
        while (done < length) {
            mac.reset();
            mac.update(t);
            mac.update(info);
            t = mac.doFinal(new byte[]{(byte) counter});
            int take = Math.min(t.length, length - done);
            System.arraycopy(t, 0, out, done, take);
            done += take;
            counter++;
        }
        return out;
    }

    private static byte[] pbkdf2(char[] password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    // --- EncString -------------------------------------------------------

    /** Encrypt as type 2 (AesCbc256_HmacSha256_B64), the only type we write. */
    public static String encrypt(SymmetricKey key, byte[] plaintext) throws Exception {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.enc, "AES"),
                new IvParameterSpec(iv));
        byte[] data = cipher.doFinal(plaintext);
        byte[] mac = hmac(key.mac, iv, data);
        Base64.Encoder b64 = Base64.getEncoder();
        return "2." + b64.encodeToString(iv) + "|" + b64.encodeToString(data)
                + "|" + b64.encodeToString(mac);
    }

    public static String encryptString(SymmetricKey key, String plaintext) throws Exception {
        return encrypt(key, plaintext.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Decrypt an EncString. Type 2 verifies HMAC (constant-time) before any
     * decryption. Type 0 (legacy, no MAC) decrypts with the encryption key
     * half only and is never produced. Other types refuse loudly by number.
     */
    public static byte[] decrypt(SymmetricKey key, String encString) throws Exception {
        if (encString == null) throw new IllegalArgumentException("null EncString");
        int dot = encString.indexOf('.');
        if (dot < 0) throw new IllegalArgumentException("EncString missing type prefix");
        int type;
        try {
            type = Integer.parseInt(encString.substring(0, dot));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("EncString bad type prefix", e);
        }
        String[] parts = encString.substring(dot + 1).split("\\|", -1);
        Base64.Decoder b64 = Base64.getDecoder();
        if (type == 2) {
            if (parts.length != 3) {
                throw new IllegalArgumentException(
                        "type 2 EncString must have iv|data|mac, got " + parts.length + " parts");
            }
            byte[] iv = b64.decode(parts[0]);
            byte[] data = b64.decode(parts[1]);
            byte[] mac = b64.decode(parts[2]);
            if (iv.length != 16 || mac.length != 32) {
                throw new IllegalArgumentException(
                        "type 2 EncString bad iv/mac length " + iv.length + "/" + mac.length);
            }
            byte[] expected = hmac(key.mac, iv, data);
            if (!MessageDigest.isEqual(expected, mac)) {
                throw new SecurityException("EncString MAC verification failed");
            }
            return aesCbcDecrypt(key.enc, iv, data);
        }
        if (type == 0) {
            if (parts.length != 2) {
                throw new IllegalArgumentException(
                        "type 0 EncString must have iv|data, got " + parts.length + " parts");
            }
            byte[] iv = b64.decode(parts[0]);
            byte[] data = b64.decode(parts[1]);
            return aesCbcDecrypt(key.enc, iv, data);
        }
        throw new IllegalArgumentException(
                "unsupported EncString type " + type
                        + " (sigil v1 supports type 2, legacy type 0 read-only)");
    }

    public static String decryptString(SymmetricKey key, String encString) throws Exception {
        return new String(decrypt(key, encString), StandardCharsets.UTF_8);
    }

    /** Unwrap the 64-byte user key from profile.key using the stretched key. */
    public static SymmetricKey unwrapUserKey(byte[] masterKey, String encryptedUserKey)
            throws Exception {
        byte[] raw = decrypt(stretchedKey(masterKey), encryptedUserKey);
        return SymmetricKey.from64(raw);
    }

    private static byte[] aesCbcDecrypt(byte[] encKey, byte[] iv, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"),
                new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    private static byte[] hmac(byte[] macKey, byte[]... chunks) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
        for (byte[] chunk : chunks) mac.update(chunk);
        return mac.doFinal();
    }
}
