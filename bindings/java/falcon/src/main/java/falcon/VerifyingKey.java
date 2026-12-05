package falcon;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Objects;

/** A decoded verifying key. Verification is thread-safe. */
public final class VerifyingKey {
    private static final byte[] EMPTY = new byte[0];

    private final Degree degree;
    private final byte[] encoded;
    final ByteBuffer decoded;

    /** Decodes an encoded verifying key. */
    public VerifyingKey(byte[] encoded) {
        this.degree = Degree.ofVerifyingKey(encoded.length);
        this.encoded = encoded.clone();
        this.decoded = Native.storage(Native.DECODED_VERIFYING_KEY_SIZE);
        Native.check(Native.verifyingKeyDecode(decoded, this.encoded));
    }

    public Degree degree() {
        return degree;
    }

    /** A copy of the encoded key. */
    public byte[] toBytes() {
        return encoded.clone();
    }

    /** Whether the signature of a raw message with an empty context is valid. */
    public boolean verify(Signature signature, byte[] message) {
        return verify(signature.bytes(), message, EMPTY, HashId.RAW);
    }

    public boolean verify(Signature signature, byte[] message, byte[] context, HashId hashId) {
        return verify(signature.bytes(), message, context, hashId);
    }

    /**
     * Whether the signature is valid. Throws {@link FalconException} for a bad argument: a context
     * over 255 bytes or an external mu that is not 64 bytes.
     */
    public boolean verify(byte[] signature, byte[] message, byte[] context, HashId hashId) {
        Objects.requireNonNull(signature, "signature");
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(context, "context");
        int status = Native.verifyDecoded(decoded, signature, context, hashId.code(), message);
        if (status == Status.INVALID_SIGNATURE.code()) return false;
        Native.check(status);
        return true;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof VerifyingKey && Arrays.equals(encoded, ((VerifyingKey) other).encoded);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(encoded);
    }

    @Override
    public String toString() {
        return "VerifyingKey(" + degree + ")";
    }
}
