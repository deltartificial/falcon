package falcon;

import java.lang.ref.Cleaner;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * A decoded signing key (120 KiB of native memory). Thread-safe, one signature at a time per key.
 * {@link #close} wipes it, as does the garbage collector when it is unreachable.
 */
public final class SigningKey implements AutoCloseable {
    public static final int RANDOMNESS_SIZE = 40;
    public static final int CONTEXT_SIZE_MAX = 255;

    private static final Cleaner CLEANER = Cleaner.create();
    static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] EMPTY = new byte[0];

    private final Degree degree;
    private final byte[] encoded;
    private final ByteBuffer decoded;
    private final Cleaner.Cleanable cleanable;

    /** Checks and decodes an encoded signing key. */
    public SigningKey(byte[] encoded) {
        this.degree = Degree.ofSigningKey(encoded.length);
        this.encoded = encoded.clone();
        this.decoded = Native.storage(Native.DECODED_SIGNING_KEY_SIZE);
        int status = Native.signingKeyDecode(decoded, this.encoded);
        if (status != Status.OK.code()) {
            Arrays.fill(this.encoded, (byte) 0);
            throw new FalconException(status);
        }
        this.cleanable = CLEANER.register(this, new Wipe(decoded, this.encoded));
    }

    public Degree degree() {
        return degree;
    }

    /** A copy of the encoded key. */
    public synchronized byte[] toBytes() {
        return encoded.clone();
    }

    public synchronized VerifyingKey verifyingKey() {
        byte[] verifyingKey = new byte[degree.verifyingKeySize()];
        Native.check(Native.signingKeyToVerifyingKey(decoded, verifyingKey));
        return new VerifyingKey(verifyingKey);
    }

    /** Signs a raw message with an empty context and fresh randomness. */
    public Signature sign(byte[] message) {
        return sign(message, EMPTY, HashId.RAW);
    }

    /** Signs the message, given as {@code hashId} says, under the context, with fresh randomness. */
    public Signature sign(byte[] message, byte[] context, HashId hashId) {
        byte[] randomness = new byte[RANDOMNESS_SIZE];
        RANDOM.nextBytes(randomness);
        try {
            return sign(message, context, hashId, randomness);
        } finally {
            Arrays.fill(randomness, (byte) 0);
        }
    }

    /** Signs with 40 bytes of randomness, which must be fresh for each signature. */
    public Signature sign(byte[] message, byte[] context, HashId hashId, byte[] randomness) {
        Objects.requireNonNull(message, "message");
        Objects.requireNonNull(context, "context");
        if (randomness.length != RANDOMNESS_SIZE) {
            throw new IllegalArgumentException("randomness must be " + RANDOMNESS_SIZE + " bytes");
        }
        byte[] signature = new byte[degree.signatureSize()];
        int status;
        synchronized (this) {
            status = Native.sign(decoded, randomness, context, hashId.code(), message, signature);
        }
        Native.check(status);
        return Signature.owning(signature);
    }

    /** Wipes the key; signing afterwards throws {@link Status#NOT_DECODED}. */
    @Override
    public synchronized void close() {
        cleanable.clean();
    }

    @Override
    public String toString() {
        return "SigningKey(" + degree + ")";
    }

    private static final class Wipe implements Runnable {
        private final ByteBuffer decoded;
        private final byte[] encoded;

        Wipe(ByteBuffer decoded, byte[] encoded) {
            this.decoded = decoded;
            this.encoded = encoded;
        }

        @Override
        public void run() {
            Native.signingKeyClear(decoded);
            Arrays.fill(encoded, (byte) 0);
        }
    }
}
