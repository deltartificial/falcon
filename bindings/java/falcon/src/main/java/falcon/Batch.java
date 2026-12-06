package falcon;

import java.lang.ref.Reference;
import java.nio.ByteBuffer;
import java.util.List;

/**
 * Items prepared once for batch verification: their signatures, contexts and messages copied into
 * one direct buffer and the C array of items built, so that each {@link #verify} is one native call
 * with no copy. The batch holds its keys; later changes to the items do not affect it. Thread-safe.
 */
public final class Batch {
    private static final int FIELDS = 6;
    private static final int ITEM_SIZE = Native.batchItemSize();

    private final int count;
    private final ByteBuffer[] keys;
    private final ByteBuffer data;
    private final ByteBuffer table;

    public Batch(List<BatchItem> items) {
        count = items.size();
        long total = 0;
        for (BatchItem item : items) {
            total += (long) item.signature.length + item.context.length + item.message.length;
        }
        if (total > Integer.MAX_VALUE || (long) count * ITEM_SIZE > Native.STORAGE_SIZE_MAX) {
            throw new IllegalArgumentException("batch over 2 GiB");
        }
        keys = new ByteBuffer[count];
        int[] layout = new int[count * FIELDS];
        int[] hashIds = new int[count];
        data = ByteBuffer.allocateDirect((int) total);
        for (int i = 0; i < count; i++) {
            BatchItem item = items.get(i);
            keys[i] = item.key.decoded;
            hashIds[i] = item.hashId.code();
            int field = i * FIELDS;
            field = put(layout, field, item.signature);
            field = put(layout, field, item.context);
            put(layout, field, item.message);
        }
        table = Native.storage(count * ITEM_SIZE);
        Native.check(Native.batchTable(keys, data, layout, hashIds, table));
    }

    private int put(int[] layout, int field, byte[] bytes) {
        layout[field] = data.position();
        layout[field + 1] = bytes.length;
        data.put(bytes);
        return field + 2;
    }

    /** The number of items. */
    public int size() {
        return count;
    }

    /**
     * For each item, whether its {@link VerifyingKey#verify} would return true (false for any
     * error), on up to {@code workers} native threads (0: one per CPU, capped at 64).
     */
    public boolean[] verify(int workers) {
        byte[] results = new byte[count];
        try {
            Native.check(Native.verifyBatchTable(table, count, results, Math.max(workers, 0)));
        } finally {
            Reference.reachabilityFence(this);
        }
        boolean[] valid = new boolean[count];
        for (int i = 0; i < count; i++) {
            valid[i] = results[i] == 1;
        }
        return valid;
    }

    /** {@link #verify(int)} on one worker per CPU. */
    public boolean[] verify() {
        return verify(0);
    }
}
