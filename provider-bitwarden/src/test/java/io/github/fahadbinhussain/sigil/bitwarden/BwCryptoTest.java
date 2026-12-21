package io.github.fahadbinhussain.sigil.bitwarden;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.fail;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.Test;

public class BwCryptoTest {

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    @Test
    public void pbkdf2MasterKeyVector() throws Exception {
        // Independent vector (Python hashlib.pbkdf2_hmac).
        byte[] mk = BwCrypto.masterKey(" User@Example.com ", "password".toCharArray(),
                new BwCrypto.KdfSettings(BwCrypto.KDF_PBKDF2, 100000, 0, 0));
        assertArrayEquals(
                hex("69859b2e33f86e822289e771acd0d98b8be0792c55d28f954537ac672c7f7636"), mk);
    }

    @Test
    public void masterPasswordHashVector() throws Exception {
        byte[] mk = hex("69859b2e33f86e822289e771acd0d98b8be0792c55d28f954537ac672c7f7636");
        assertEquals("DYjJdThDE950cHjRk/Wn11QUSWiNDQIelXDmGp9wV8w=",
                BwCrypto.masterPasswordHash(mk, "password".toCharArray()));
    }

    @Test
    public void hkdfExpandVectors() throws Exception {
        // Independent vectors (Python hmac HKDF-Expand, PRK = 00..1f).
        byte[] prk = new byte[32];
        for (int i = 0; i < 32; i++) prk[i] = (byte) i;
        BwCrypto.SymmetricKey stretched = BwCrypto.stretchedKey(prk);
        assertArrayEquals(
                hex("9c5639fac602366b486253191cb7900d7d8e3a1514676b118d5803a11dd97213"),
                stretched.enc);
        assertArrayEquals(
                hex("cce388b4ac0f05edee78d40dcbe78a7715640de75ed9ba06942fb42398d6b1f1"),
                stretched.mac);
    }

    @Test
    public void encStringRoundTripAndTamperRefused() throws Exception {
        BwCrypto.SymmetricKey key = BwCrypto.SymmetricKey.from64(new byte[64]);
        String enc = BwCrypto.encryptString(key, "hello sigil");
        assertEquals("hello sigil", BwCrypto.decryptString(key, enc));
        // Flip a character in the data segment: MAC must refuse before decrypt.
        String[] parts = enc.split("\\|");
        char[] data = parts[1].toCharArray();
        data[0] = data[0] == 'A' ? 'B' : 'A';
        String tampered = parts[0] + "|" + new String(data) + "|" + parts[2];
        try {
            BwCrypto.decryptString(key, tampered);
            fail("tampered EncString must be refused");
        } catch (SecurityException expected) {
            // MAC verification failed, as required.
        }
    }

    @Test
    public void unsupportedEncStringTypeRefusedLoudly() throws Exception {
        BwCrypto.SymmetricKey key = BwCrypto.SymmetricKey.from64(new byte[64]);
        try {
            BwCrypto.decrypt(key, "7.AAAA|AAAA|AAAA");
            fail("type 7 must be refused");
        } catch (IllegalArgumentException expected) {
            assertEquals(true, expected.getMessage().contains("type 7"));
        }
    }

    @Test
    public void userKeyWrapUnwrap() throws Exception {
        byte[] masterKey = new byte[32];
        Arrays.fill(masterKey, (byte) 7);
        byte[] userKeyRaw = new byte[64];
        for (int i = 0; i < 64; i++) userKeyRaw[i] = (byte) (i + 1);
        String wrapped = BwCrypto.encrypt(BwCrypto.stretchedKey(masterKey), userKeyRaw);
        BwCrypto.SymmetricKey unwrapped = BwCrypto.unwrapUserKey(masterKey, wrapped);
        assertArrayEquals(userKeyRaw, unwrapped.to64());
    }

    @Test
    public void argon2idDeterministicAndSaltSensitive() throws Exception {
        BwCrypto.KdfSettings kdf =
                new BwCrypto.KdfSettings(BwCrypto.KDF_ARGON2ID, 3, 32, 4);
        byte[] a = BwCrypto.masterKey("user@example.com", "password".toCharArray(), kdf);
        byte[] b = BwCrypto.masterKey("user@example.com", "password".toCharArray(), kdf);
        byte[] c = BwCrypto.masterKey("other@example.com", "password".toCharArray(), kdf);
        assertEquals(32, a.length);
        assertArrayEquals(a, b);
        assertFalse(Arrays.equals(a, c));
    }

    @Test
    public void kdfBoundsRefused() {
        try {
            BwCrypto.checkKdfBounds(new BwCrypto.KdfSettings(BwCrypto.KDF_PBKDF2, 100, 0, 0));
            fail("weak PBKDF2 must be refused");
        } catch (IllegalArgumentException expected) {
            // refused
        }
        try {
            BwCrypto.checkKdfBounds(new BwCrypto.KdfSettings(BwCrypto.KDF_ARGON2ID, 3, 8192, 4));
            fail("huge Argon2 memory must be refused");
        } catch (IllegalArgumentException expected) {
            // refused
        }
    }

    @Test
    public void utf8RoundTrip() throws Exception {
        BwCrypto.SymmetricKey key = BwCrypto.SymmetricKey.from64(new byte[64]);
        String text = "পাসকি ✓";
        assertEquals(text, BwCrypto.decryptString(key, BwCrypto.encryptString(key, text)));
        assertEquals(text.getBytes(StandardCharsets.UTF_8).length > text.length(), true);
    }
}
