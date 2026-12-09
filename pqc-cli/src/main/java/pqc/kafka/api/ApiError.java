package pqc.kafka.api;

/** An error that maps directly to an HTTP status and a JSON {"error": message} body. */
final class ApiError extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int status;

    ApiError(int status, String message) {
        super(message);
        this.status = status;
    }

    int status() {
        return status;
    }
}
