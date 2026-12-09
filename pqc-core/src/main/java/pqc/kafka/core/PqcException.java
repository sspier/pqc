package pqc.kafka.core;

/** Raised for malformed envelopes, unknown keys, failed authentication and bad key material. */
public class PqcException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public PqcException(String message) {
        super(message);
    }

    public PqcException(String message, Throwable cause) {
        super(message, cause);
    }
}
