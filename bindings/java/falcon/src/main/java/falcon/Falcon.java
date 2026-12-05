package falcon;

import java.util.List;

/** Batch verification. */
public final class Falcon {
    private Falcon() {}

    /**
     * For each item, whether its {@link VerifyingKey#verify} would return true (false for any
     * error), on up to {@code workers} native threads (0: one per CPU, capped at 64). The same as
     * {@code new Batch(items).verify(workers)}; keep the {@link Batch} to verify the items again.
     */
    public static boolean[] verifyBatch(List<BatchItem> items, int workers) {
        return new Batch(items).verify(workers);
    }

    /** {@link #verifyBatch(List, int)} on one worker per CPU. */
    public static boolean[] verifyBatch(List<BatchItem> items) {
        return verifyBatch(items, 0);
    }
}
