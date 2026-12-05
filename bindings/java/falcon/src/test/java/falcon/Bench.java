package falcon;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Sign and verify as bindings/bench.c times them, in microseconds per call. */
final class Bench {
    static final int ROUNDS = 5;
    static final int SIGN_ITERATIONS = 2000;
    static final int VERIFY_ITERATIONS = 10000;

    public static void main(String[] arguments) {
        // Warm-up: the JIT compiles the binding before the timed rounds.
        run(Degree.FALCON_512, false);
        run(Degree.FALCON_512, true);
        run(Degree.FALCON_1024, true);
    }

    static void run(Degree degree, boolean print) {
        KeyPair pair = KeyPair.generate(degree, new byte[KeyPair.SEED_SIZE]);
        SigningKey key = pair.signingKey();
        VerifyingKey verifyingKey = pair.verifyingKey();
        byte[] message = "message".getBytes(StandardCharsets.US_ASCII);
        byte[] context = new byte[0];
        byte[] randomness = new byte[SigningKey.RANDOMNESS_SIZE];
        Signature signature = null;
        double signBest = Double.MAX_VALUE;
        double verifyBest = Double.MAX_VALUE;
        for (int round = 0; round < ROUNDS; round++) {
            long start = System.nanoTime();
            for (int index = 0; index < SIGN_ITERATIONS; index++) {
                randomness[0] = (byte) index;
                randomness[1] = (byte) (index >> 8);
                signature = key.sign(message, context, HashId.RAW, randomness);
            }
            double sign = (System.nanoTime() - start) / 1e3 / SIGN_ITERATIONS;
            start = System.nanoTime();
            for (int index = 0; index < VERIFY_ITERATIONS; index++) {
                if (!verifyingKey.verify(signature, message, context, HashId.RAW)) throw new AssertionError();
            }
            double verify = (System.nanoTime() - start) / 1e3 / VERIFY_ITERATIONS;
            signBest = Math.min(signBest, sign);
            verifyBest = Math.min(verifyBest, verify);
        }
        if (print) {
            System.out.printf(Locale.ROOT, "Falcon-%-5d sign %7.2f us   verify %6.2f us%n", degree.n(), signBest, verifyBest);
        }
    }
}
