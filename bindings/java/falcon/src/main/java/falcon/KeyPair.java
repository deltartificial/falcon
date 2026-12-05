package falcon;

import java.security.SecureRandom;
import java.util.Arrays;

/** A signing key and its verifying key. */
public final class KeyPair {
    public static final int SEED_SIZE = 32;

    private final SigningKey signingKey;
    private final VerifyingKey verifyingKey;

    private KeyPair(SigningKey signingKey, VerifyingKey verifyingKey) {
        this.signingKey = signingKey;
        this.verifyingKey = verifyingKey;
    }

    /** A key pair from a fresh seed of {@link SecureRandom}. */
    public static KeyPair generate(Degree degree) {
        byte[] seed = new byte[SEED_SIZE];
        new SecureRandom().nextBytes(seed);
        try {
            return generate(degree, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /** The key pair of a 32-byte seed, which must come from a cryptographic random source. */
    public static KeyPair generate(Degree degree, byte[] seed) {
        Encoded encoded = generateEncoded(degree, seed);
        try {
            return new KeyPair(new SigningKey(encoded.signingKey()), new VerifyingKey(encoded.verifyingKey()));
        } finally {
            Arrays.fill(encoded.signingKey(), (byte) 0);
        }
    }

    /**
     * The encoded keys of {@link #generate(Degree, byte[])}, not decoded. The caller wipes the
     * signing key ({@code Arrays.fill}) when done with it.
     */
    public static Encoded generateEncoded(Degree degree, byte[] seed) {
        if (seed.length != SEED_SIZE) {
            throw new IllegalArgumentException("seed must be " + SEED_SIZE + " bytes");
        }
        byte[] signingKey = new byte[degree.signingKeySize()];
        byte[] verifyingKey = new byte[degree.verifyingKeySize()];
        int status = Native.keygen(
                degree.logn(), seed, signingKey, verifyingKey, Native.storage(Native.KEYGEN_SCRATCH_SIZE));
        if (status != Status.OK.code()) {
            Arrays.fill(signingKey, (byte) 0);
            throw new FalconException(status);
        }
        return new Encoded(signingKey, verifyingKey);
    }

    /** An encoded signing key and its encoded verifying key. */
    public record Encoded(byte[] signingKey, byte[] verifyingKey) {}

    public SigningKey signingKey() {
        return signingKey;
    }

    public VerifyingKey verifyingKey() {
        return verifyingKey;
    }
}
