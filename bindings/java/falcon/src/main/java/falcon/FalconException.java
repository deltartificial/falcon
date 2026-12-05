package falcon;

import java.util.Locale;

/** A status of the C ABI other than {@link Status#OK}. */
public final class FalconException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final Status status;

    public FalconException(Status status) {
        super(status.name().toLowerCase(Locale.ROOT).replace('_', ' '));
        this.status = status;
    }

    FalconException(int code) {
        this(Status.of(code));
    }

    public Status status() {
        return status;
    }
}
