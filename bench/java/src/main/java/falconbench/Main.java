package falconbench;

import falcon.Batch;
import falcon.BatchItem;
import falcon.Degree;
import falcon.HashId;
import falcon.KeyPair;
import falcon.Signature;
import falcon.SigningKey;
import falcon.VerifyingKey;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.LongSupplier;

/**
 * The Java harness of docs/BENCH.md: the JNI binding of bindings/java. Key generation returns the
 * encoded keys (KeyPair.generateEncoded); batch verification verifies a Batch prepared once.
 */
public final class Main {
    static final int KEYGEN_BATCH = 1;
    static final int SIGN_BATCH = 16;
    static final int VERIFY_BATCH = 128;
    static final int BATCH_ITEMS = 512;
    static final byte[] MESSAGE = "message".getBytes(StandardCharsets.US_ASCII);
    static final byte[] EMPTY = new byte[0];

    static int[] logns = {9, 10};
    static int iterations = 30;
    static int warmup = 3;
    static int threads = 0;

    private Main() {}

    static void fail(String what) {
        System.err.println("bench-java: " + what);
        System.exit(1);
    }

    static void parse(String[] arguments) {
        if (arguments.length % 2 != 0) fail("missing argument value");
        for (int i = 0; i < arguments.length; i += 2) {
            String name = arguments[i];
            String value = arguments[i + 1];
            switch (name) {
                case "--params" -> logns = switch (value) {
                    case "512" -> new int[] {9};
                    case "1024" -> new int[] {10};
                    case "all" -> new int[] {9, 10};
                    default -> {
                        fail("--params is 512, 1024 or all");
                        yield null;
                    }
                };
                case "--iterations" -> iterations = Integer.parseInt(value);
                case "--warmup" -> warmup = Integer.parseInt(value);
                case "--threads" -> threads = Integer.parseInt(value);
                default -> fail("unknown argument " + name);
            }
        }
        if (iterations < 1) fail("--iterations is at least 1");
    }

    static byte[] counterBytes(int size, long counter) {
        byte[] bytes = new byte[size];
        ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putLong(counter);
        return bytes;
    }

    static int fnv1a(byte[] bytes) {
        int state = 0x811c9dc5;
        for (byte b : bytes) state = (state ^ (b & 0xff)) * 0x01000193;
        return state;
    }

    static void emit(String op, int logn, int batch, int opThreads, long[] samples, String check) {
        Arrays.sort(samples);
        int n = samples.length;
        double middle = n % 2 == 1 ? samples[n / 2] : (samples[n / 2 - 1] + samples[n / 2]) / 2.0;
        double median = middle / batch;
        StringBuilder line = new StringBuilder(String.format(Locale.ROOT,
                "{\"lang\":\"java\",\"op\":\"%s\",\"logn\":%d,\"iterations\":%d,\"batch\":%d,\"threads\":%d,"
                        + "\"median_ns\":%.1f,\"min_ns\":%.1f,\"ops_per_s\":%.1f",
                op, logn, iterations, batch, opThreads, median, (double) samples[0] / batch, 1e9 / median));
        if (check != null) line.append(",\"check\":\"").append(check).append('"');
        System.out.println(line.append('}'));
    }

    static long[] sample(LongSupplier body) {
        long[] samples = new long[iterations];
        for (int i = 0; i < warmup + iterations; i++) {
            long elapsed = body.getAsLong();
            if (i >= warmup) samples[i - warmup] = elapsed;
        }
        return samples;
    }

    static void run(int logn) {
        Degree degree = logn == 9 ? Degree.FALCON_512 : Degree.FALCON_1024;
        byte[] seed = new byte[KeyPair.SEED_SIZE];
        for (int i = 0; i < seed.length; i++) seed[i] = (byte) i;
        KeyPair pair = KeyPair.generate(degree, seed);
        SigningKey signingKey = pair.signingKey();
        VerifyingKey verifyingKey = pair.verifyingKey();
        Signature reference = signingKey.sign(MESSAGE, EMPTY, HashId.RAW, counterBytes(40, 0));
        if (!verifyingKey.verify(reference, MESSAGE)) fail("reference signature");

        long[] counter = {0};
        emit("keygen", logn, KEYGEN_BATCH, 1, sample(() -> {
            long start = System.nanoTime();
            for (int i = 0; i < KEYGEN_BATCH; i++) KeyPair.generateEncoded(degree, counterBytes(32, counter[0]++));
            return System.nanoTime() - start;
        }), null);

        counter[0] = 0;
        emit("sign", logn, SIGN_BATCH, 1, sample(() -> {
            Signature last = null;
            long start = System.nanoTime();
            for (int i = 0; i < SIGN_BATCH; i++) {
                last = signingKey.sign(MESSAGE, EMPTY, HashId.RAW, counterBytes(40, counter[0]++));
            }
            long elapsed = System.nanoTime() - start;
            if (!verifyingKey.verify(last, MESSAGE)) fail("sign");
            return elapsed;
        }), String.format("%08x", fnv1a(reference.toBytes())));

        emit("verify", logn, VERIFY_BATCH, 1, sample(() -> {
            long start = System.nanoTime();
            for (int i = 0; i < VERIFY_BATCH; i++) {
                if (!verifyingKey.verify(reference, MESSAGE)) fail("verify");
            }
            return System.nanoTime() - start;
        }), null);

        List<BatchItem> items = new ArrayList<>();
        for (int i = 0; i < BATCH_ITEMS; i++) {
            byte[] message = counterBytes(8, i);
            items.add(new BatchItem(verifyingKey, signingKey.sign(message, EMPTY, HashId.RAW, counterBytes(40, i)), message));
        }
        Batch batch = new Batch(items);
        emit("batch-verify", logn, BATCH_ITEMS, threads, sample(() -> {
            long start = System.nanoTime();
            boolean[] results = batch.verify(threads);
            long elapsed = System.nanoTime() - start;
            for (boolean valid : results) {
                if (!valid) fail("batch-verify");
            }
            return elapsed;
        }), null);
    }

    public static void main(String[] arguments) {
        parse(arguments);
        for (int logn : logns) run(logn);
    }
}
