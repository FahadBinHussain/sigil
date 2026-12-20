package io.github.fahadbinhussain.sigil.protocol;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Encoder for the SafeParcelable-style response Chrome expects in the
 * FIDO2_CREDENTIAL_EXTRA intent extra (see Chromium Fido2Api.parseResponse).
 *
 * Format: an object is a header int (tag | 0xffff << 16) followed by a length
 * int, then tag-length-value fields. Byte-array values use Android Parcel
 * encoding: int length, raw bytes, zero padding to a 4-byte boundary.
 * Pure Java so it is unit-testable off-device.
 */
public final class SafeParcel {
    static final int OBJECT_MAGIC = 20293;

    private SafeParcel() {}

    /** Assertion response: outer field 5 {2 keyHandle, 3 clientDataJson,
     *  4 authenticatorData, 5 signature, 6 userHandle?}. */
    public static byte[] assertionResponse(byte[] credentialId, byte[] clientDataJson,
            byte[] authenticatorData, byte[] signature, byte[] userHandle) {
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        writeBytesField(inner, 2, credentialId);
        writeBytesField(inner, 3, clientDataJson);
        writeBytesField(inner, 4, authenticatorData);
        writeBytesField(inner, 5, signature);
        if (userHandle != null && userHandle.length > 0) {
            writeBytesField(inner, 6, userHandle);
        }
        return wrap(5, inner.toByteArray());
    }

    /** Attestation response: outer field 4 {2 keyHandle, 3 clientDataJson,
     *  4 attestationObject, 5 transports?}. Transports are written as a
     *  Parcel string array when present; parsers that do not know the field
     *  skip it by length. */
    public static byte[] attestationResponse(byte[] credentialId, byte[] clientDataJson,
            byte[] attestationObject, String[] transports) {
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        writeBytesField(inner, 2, credentialId);
        writeBytesField(inner, 3, clientDataJson);
        writeBytesField(inner, 4, attestationObject);
        if (transports != null && transports.length > 0) {
            ByteArrayOutputStream arr = new ByteArrayOutputStream();
            writeInt(arr, transports.length);
            for (String t : transports) writeParcelString(arr, t);
            writeField(inner, 5, arr.toByteArray());
        }
        return wrap(4, inner.toByteArray());
    }

    /** Error response: outer field 6 {2 code, 3 message?}. */
    public static byte[] errorResponse(int code, String message) {
        ByteArrayOutputStream inner = new ByteArrayOutputStream();
        ByteArrayOutputStream codeBytes = new ByteArrayOutputStream();
        writeInt(codeBytes, code);
        writeField(inner, 2, codeBytes.toByteArray());
        if (message != null) {
            ByteArrayOutputStream msg = new ByteArrayOutputStream();
            writeParcelString(msg, message);
            writeField(inner, 3, msg.toByteArray());
        }
        return wrap(6, inner.toByteArray());
    }

    private static byte[] wrap(int outerTag, byte[] innerFields) {
        ByteArrayOutputStream object = new ByteArrayOutputStream();
        writeHeader(object, OBJECT_MAGIC, innerFields.length);
        object.write(innerFields, 0, innerFields.length);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeHeader(out, OBJECT_MAGIC, 8 + object.size());
        writeHeader(out, outerTag, object.size());
        byte[] obj = object.toByteArray();
        out.write(obj, 0, obj.length);
        return out.toByteArray();
    }

    private static void writeBytesField(ByteArrayOutputStream out, int tag, byte[] value) {
        ByteArrayOutputStream v = new ByteArrayOutputStream();
        writeInt(v, value.length);
        v.write(value, 0, value.length);
        pad4(v, value.length);
        writeField(out, tag, v.toByteArray());
    }

    private static void writeField(ByteArrayOutputStream out, int tag, byte[] value) {
        writeHeader(out, tag, value.length);
        out.write(value, 0, value.length);
    }

    private static void writeHeader(ByteArrayOutputStream out, int tag, int length) {
        writeInt(out, tag | (0xffff << 16));
        writeInt(out, length);
    }

    static void writeInt(ByteArrayOutputStream out, int v) {
        out.write(v & 0xff);
        out.write((v >> 8) & 0xff);
        out.write((v >> 16) & 0xff);
        out.write((v >> 24) & 0xff);
    }

    /** Android Parcel string: int char count, UTF-16LE chars, NUL, pad to 4. */
    private static void writeParcelString(ByteArrayOutputStream out, String s) {
        if (s == null) {
            writeInt(out, -1);
            return;
        }
        writeInt(out, s.length());
        byte[] utf16 = s.getBytes(StandardCharsets.UTF_16LE);
        out.write(utf16, 0, utf16.length);
        out.write(0);
        out.write(0);
        pad4(out, utf16.length + 2);
    }

    private static void pad4(ByteArrayOutputStream out, int written) {
        int pad = (4 - (written % 4)) % 4;
        for (int i = 0; i < pad; i++) out.write(0);
    }
}
