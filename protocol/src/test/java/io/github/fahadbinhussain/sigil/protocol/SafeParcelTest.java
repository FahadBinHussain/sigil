package io.github.fahadbinhussain.sigil.protocol;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;
import org.junit.Test;

/** Parses our SafeParcel output the way Chromium Fido2Api.parseResponse does. */
public class SafeParcelTest {
    private static final int OBJECT_MAGIC = 20293;

    private static int[] readHeader(ByteBuffer buf) {
        int a = buf.getInt();
        int tag = a & 0xffff;
        int length = (a >> 16) & 0xffff;
        if (length == 0xffff) length = buf.getInt();
        return new int[] {tag, length};
    }

    private static byte[] readByteArray(ByteBuffer buf) {
        int len = buf.getInt();
        byte[] out = new byte[len];
        buf.get(out);
        int pad = (4 - (len % 4)) % 4;
        buf.position(buf.position() + pad);
        return out;
    }

    /** Returns outer tag -> (field tag -> bytes) for byte-array fields. */
    private static Map<Integer, Map<Integer, byte[]>> parse(byte[] bytes) {
        ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int[] h = readHeader(buf);
        assertEquals(OBJECT_MAGIC, h[0]);
        int end = buf.position() + h[1];
        Map<Integer, Map<Integer, byte[]>> result = new HashMap<>();
        while (buf.position() < end) {
            int[] outer = readHeader(buf);
            int outerEnd = buf.position() + outer[1];
            int[] obj = readHeader(buf);
            assertEquals(OBJECT_MAGIC, obj[0]);
            int objEnd = buf.position() + obj[1];
            assertEquals(outerEnd, objEnd);
            Map<Integer, byte[]> fields = new HashMap<>();
            while (buf.position() < objEnd) {
                int[] f = readHeader(buf);
                int fieldEnd = buf.position() + f[1];
                int save = buf.position();
                try {
                    fields.put(f[0], readByteArray(buf));
                } catch (RuntimeException e) {
                    buf.position(save);
                }
                buf.position(fieldEnd);
            }
            result.put(outer[0], fields);
        }
        assertEquals(bytes.length, buf.position());
        return result;
    }

    @Test
    public void assertionRoundTrip() {
        byte[] cred = {1, 2, 3, 4, 5};
        byte[] cdj = "{\"type\":\"webauthn.get\"}".getBytes();
        byte[] authData = new byte[37];
        byte[] sig = new byte[71];
        byte[] user = {9, 8, 7};
        Map<Integer, Map<Integer, byte[]>> parsed =
                parse(SafeParcel.assertionResponse(cred, cdj, authData, sig, user));
        Map<Integer, byte[]> f = parsed.get(5);
        assertArrayEquals(cred, f.get(2));
        assertArrayEquals(cdj, f.get(3));
        assertArrayEquals(authData, f.get(4));
        assertArrayEquals(sig, f.get(5));
        assertArrayEquals(user, f.get(6));
    }

    @Test
    public void assertionWithoutUserHandle() {
        Map<Integer, Map<Integer, byte[]>> parsed = parse(SafeParcel.assertionResponse(
                new byte[16], new byte[10], new byte[37], new byte[70], null));
        assertTrue(parsed.get(5).containsKey(5));
        assertTrue(!parsed.get(5).containsKey(6));
    }

    @Test
    public void attestationRoundTrip() {
        byte[] cred = new byte[32];
        byte[] cdj = new byte[100];
        byte[] att = new byte[200];
        Map<Integer, Map<Integer, byte[]>> parsed = parse(
                SafeParcel.attestationResponse(cred, cdj, att, new String[] {"internal"}));
        Map<Integer, byte[]> f = parsed.get(4);
        assertArrayEquals(cred, f.get(2));
        assertArrayEquals(cdj, f.get(3));
        assertArrayEquals(att, f.get(4));
    }

    @Test
    public void errorRoundTrip() {
        byte[] bytes = SafeParcel.errorResponse(35, "cancelled");
        ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int[] h = readHeader(buf);
        assertEquals(OBJECT_MAGIC, h[0]);
        int[] outer = readHeader(buf);
        assertEquals(6, outer[0]);
        int[] obj = readHeader(buf);
        assertEquals(OBJECT_MAGIC, obj[0]);
        int objEnd = buf.position() + obj[1];
        Integer code = null;
        while (buf.position() < objEnd) {
            int[] f = readHeader(buf);
            int fieldEnd = buf.position() + f[1];
            if (f[0] == 2) code = buf.getInt();
            buf.position(fieldEnd);
        }
        assertEquals(Integer.valueOf(35), code);
    }
}
