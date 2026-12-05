package falcon;

import java.nio.ByteBuffer;
import java.util.List;

/** Batch verification. */
public final class Falcon {
    private static final int FIELDS = 6;

    private Falcon() {}

    /**
     * For each item, whether its {@link VerifyingKey#verify} would return true (false for any
     * error), on up to {@code workers} native threads (0: one per CPU, capped at 64).
     */
    public static boolean[] verifyBatch(List<BatchItem> items, int workers) {
        int count = items.size();
        ByteBuffer[] keys = new ByteBuffer[count];
        int[] layout = new int[count * FIELDS];
        int[] hashIds = new int[count];
        long total = 0;
        for (BatchItem item : items) {
            total += (long) item.signature.length + item.context.length + item.message.length;
        }
        if (total > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("batch over 2 GiB");
        }
        ByteBuffer data = ByteBuffer.allocateDirect((int) total);
        for (int i = 0; i < count; i++) {
            BatchItem item = items.get(i);
            keys[i] = item.key.decoded;
            hashIds[i] = item.hashId.code();
            int field = i * FIELDS;
            for (byte[] bytes : new byte[][] {item.signature, item.context, item.message}) {
                layout[field++] = data.position();
                layout[field++] = bytes.length;
                data.put(bytes);
            }
        }
        byte[] results = new byte[count];
        Native.check(Native.verifyBatch(keys, data, layout, hashIds, results, Math.max(workers, 0)));
        boolean[] valid = new boolean[count];
        for (int i = 0; i < count; i++) {
            valid[i] = results[i] == 1;
        }
        return valid;
    }

    /** {@link #verifyBatch(List, int)} on one worker per CPU. */
    public static boolean[] verifyBatch(List<BatchItem> items) {
        return verifyBatch(items, 0);
    }
}
