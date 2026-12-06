package falcon;

import java.util.Arrays;

/** An encoded signature. */
public final class Signature {
    private final byte[] bytes;

    public Signature(byte[] bytes) {
        this(bytes.clone(), null);
    }

    private Signature(byte[] bytes, Void owned) {
        this.bytes = bytes;
    }

    /** The signature of {@code bytes} itself, which the caller no longer changes. */
    static Signature owning(byte[] bytes) {
        return new Signature(bytes, null);
    }

    /** A copy of the encoded signature. */
    public byte[] toBytes() {
        return bytes.clone();
    }

    byte[] bytes() {
        return bytes;
    }

    public int length() {
        return bytes.length;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Signature && Arrays.equals(bytes, ((Signature) other).bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "Signature(" + bytes.length + " bytes)";
    }
}
