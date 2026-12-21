package io.github.fahadbinhussain.sigil.protocol;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

public class OtaManifestTest {

    private static final String SHA =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static String manifest(long floor) {
        return "{\"apps\":{"
                + "\"io.github.fahadbinhussain.sigil\":{"
                + "\"versionName\":\"0.1.1-spike\",\"versionCode\":2,"
                + "\"minSupportedVersionCode\":" + floor + ","
                + "\"sizeBytes\":12345,\"sha256\":\"" + SHA + "\","
                + "\"downloadUrl\":\"https://github.com/FahadBinHussain/sigil/releases/download/v0.1.1-spike/sigil-framework-0.1.1-spike.apk\"},"
                + "\"io.github.fahadbinhussain.sigil.dummy\":{"
                + "\"versionName\":\"0.1.1-spike\",\"versionCode\":2,"
                + "\"minSupportedVersionCode\":1,"
                + "\"sizeBytes\":999,\"sha256\":\"" + SHA + "\","
                + "\"downloadUrl\":\"https://example.com/dummy.apk\"}"
                + "}}";
    }

    @Test
    public void parsesEntryForPackage() {
        OtaManifest.Entry e = OtaManifest.parse(manifest(1), "io.github.fahadbinhussain.sigil");
        assertEquals("0.1.1-spike", e.versionName);
        assertEquals(2, e.versionCode);
        assertEquals(1, e.minSupportedVersionCode);
        assertEquals(12345, e.sizeBytes);
        assertEquals(SHA, e.sha256);
        assertTrue(e.isUpdateFor(1));
        assertFalse(e.isUpdateFor(2));
        assertFalse(e.isBelowFloor(1));
    }

    @Test
    public void floorIsClampedToPublishedBuild() {
        // A floor typo above the published build must never brick every client.
        OtaManifest.Entry e = OtaManifest.parse(manifest(999), "io.github.fahadbinhussain.sigil");
        assertEquals(2, e.minSupportedVersionCode);
        assertTrue(e.isBelowFloor(1));
        assertFalse(e.isBelowFloor(2));
    }

    @Test
    public void missingPackageThrows() {
        try {
            OtaManifest.parse(manifest(1), "com.example.other");
            fail("expected throw");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("com.example.other"));
        }
    }

    @Test
    public void malformedJsonThrows() {
        try {
            OtaManifest.parse("{\"apps\":", "io.github.fahadbinhussain.sigil");
            fail("expected throw");
        } catch (IllegalArgumentException expected) {
            // loud failure is the contract
        }
    }

    @Test
    public void badShaThrows() {
        String json = manifest(1).replace(SHA, "nothex");
        try {
            OtaManifest.parse(json, "io.github.fahadbinhussain.sigil");
            fail("expected throw");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("sha256"));
        }
    }

    @Test
    public void nonHttpsDownloadThrows() {
        String json = manifest(1).replace("https://github.com", "http://github.com");
        try {
            OtaManifest.parse(json, "io.github.fahadbinhussain.sigil");
            fail("expected throw");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("https"));
        }
    }
}
