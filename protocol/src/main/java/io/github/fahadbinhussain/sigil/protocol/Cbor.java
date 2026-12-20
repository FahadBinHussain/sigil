package io.github.fahadbinhussain.sigil.protocol;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/** Minimal CBOR encoder: maps with int/text keys, text, bytes, ints, arrays.
 *  Enough for COSE keys and fmt=none attestation objects. */
public final class Cbor {
    private Cbor() {}

    public static byte[] encode(Object value) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        encodeInto(out, value);
        return out.toByteArray();
    }

    @SuppressWarnings("unchecked")
    private static void encodeInto(ByteArrayOutputStream out, Object value) {
        if (value instanceof Map) {
            Map<Object, Object> map = (Map<Object, Object>) value;
            writeHead(out, 5, map.size());
            for (Map.Entry<Object, Object> e : map.entrySet()) {
                encodeInto(out, e.getKey());
                encodeInto(out, e.getValue());
            }
        } else if (value instanceof List) {
            List<Object> list = (List<Object>) value;
            writeHead(out, 4, list.size());
            for (Object item : list) encodeInto(out, item);
        } else if (value instanceof byte[]) {
            byte[] bytes = (byte[]) value;
            writeHead(out, 2, bytes.length);
            out.write(bytes, 0, bytes.length);
        } else if (value instanceof String) {
            byte[] utf8 = ((String) value).getBytes(StandardCharsets.UTF_8);
            writeHead(out, 3, utf8.length);
            out.write(utf8, 0, utf8.length);
        } else if (value instanceof Integer || value instanceof Long) {
            long v = ((Number) value).longValue();
            if (v >= 0) {
                writeHead(out, 0, v);
            } else {
                writeHead(out, 1, -1 - v);
            }
        } else {
            throw new IllegalArgumentException("unsupported CBOR value: " + value);
        }
    }

    private static void writeHead(ByteArrayOutputStream out, int major, long arg) {
        int mt = major << 5;
        if (arg < 24) {
            out.write(mt | (int) arg);
        } else if (arg <= 0xff) {
            out.write(mt | 24);
            out.write((int) arg);
        } else if (arg <= 0xffff) {
            out.write(mt | 25);
            out.write((int) (arg >> 8));
            out.write((int) arg);
        } else if (arg <= 0xffffffffL) {
            out.write(mt | 26);
            for (int i = 3; i >= 0; i--) out.write((int) (arg >> (8 * i)));
        } else {
            out.write(mt | 27);
            for (int i = 7; i >= 0; i--) out.write((int) (arg >> (8 * i)));
        }
    }
}
