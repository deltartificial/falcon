package falcon;

/** FN-DSA-512 or FN-DSA-1024, with its encoded sizes. */
public enum Degree {
    FALCON_512(9, 1345, 897, 666),
    FALCON_1024(10, 2369, 1793, 1280);

    private final int logn;
    private final int signingKeySize;
    private final int verifyingKeySize;
    private final int signatureSize;

    Degree(int logn, int signingKeySize, int verifyingKeySize, int signatureSize) {
        this.logn = logn;
        this.signingKeySize = signingKeySize;
        this.verifyingKeySize = verifyingKeySize;
        this.signatureSize = signatureSize;
    }

    int logn() {
        return logn;
    }

    public int signingKeySize() {
        return signingKeySize;
    }

    public int verifyingKeySize() {
        return verifyingKeySize;
    }

    public int signatureSize() {
        return signatureSize;
    }

    /** 512 or 1024. */
    public int n() {
        return 1 << logn;
    }

    static Degree ofSigningKey(int length) {
        for (Degree degree : values()) {
            if (degree.signingKeySize == length) return degree;
        }
        throw new FalconException(Status.INVALID_SIGNING_KEY);
    }

    static Degree ofVerifyingKey(int length) {
        for (Degree degree : values()) {
            if (degree.verifyingKeySize == length) return degree;
        }
        throw new FalconException(Status.INVALID_VERIFYING_KEY);
    }
}
