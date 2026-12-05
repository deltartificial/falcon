package falcon;

/** The status codes of the C ABI. */
public enum Status {
    OK(0),
    INVALID_ARGUMENT(-1),
    BUFFER_LENGTH(-2),
    ALIGNMENT(-3),
    NOT_DECODED(-4),
    INVALID_SIGNING_KEY(-5),
    INVALID_VERIFYING_KEY(-6),
    INVALID_SIGNATURE(-7),
    CONTEXT_TOO_LONG(-8),
    INVALID_MESSAGE(-9),
    SIGNING_FAILED(-10),
    FAULT_DETECTED(-11);

    private final int code;

    Status(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }

    static Status of(int code) {
        for (Status status : values()) {
            if (status.code == code) return status;
        }
        throw new IllegalArgumentException("unknown status " + code);
    }
}
