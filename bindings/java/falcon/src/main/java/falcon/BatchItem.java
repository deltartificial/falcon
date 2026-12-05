package falcon;

import java.util.Objects;

/** One signature of a batch: its key, the signature, the message, the context and the hash id. */
public final class BatchItem {
    private static final byte[] EMPTY = new byte[0];

    final VerifyingKey key;
    final byte[] signature;
    final byte[] message;
    final byte[] context;
    final HashId hashId;

    public BatchItem(VerifyingKey key, byte[] signature, byte[] message, byte[] context, HashId hashId) {
        this.key = Objects.requireNonNull(key, "key");
        this.signature = Objects.requireNonNull(signature, "signature");
        this.message = Objects.requireNonNull(message, "message");
        this.context = Objects.requireNonNull(context, "context");
        this.hashId = Objects.requireNonNull(hashId, "hashId");
    }

    public BatchItem(VerifyingKey key, Signature signature, byte[] message) {
        this(key, signature.bytes(), message, EMPTY, HashId.RAW);
    }

    public BatchItem(VerifyingKey key, Signature signature, byte[] message, byte[] context, HashId hashId) {
        this(key, signature.bytes(), message, context, hashId);
    }
}
