package pqc.kafka.core;

/**
 * Describes what the encrypted plaintext was, so a decryptor can restore the original type. It is
 * stored in the authenticated envelope header.
 */
public final class ContentType {
    /** Opaque bytes. */
    public static final byte BYTES = 0;
    /** A UTF-8 encoded string. */
    public static final byte UTF8_STRING = 1;
    /** Kafka Connect data serialized by JsonConverter with schemas enabled (schema + payload). */
    public static final byte CONNECT_JSON = 2;

    private ContentType() {
    }

    public static String name(byte contentType) {
        switch (contentType) {
            case BYTES:
                return "bytes";
            case UTF8_STRING:
                return "utf8-string";
            case CONNECT_JSON:
                return "connect-json";
            default:
                return "unknown(" + (contentType & 0xff) + ")";
        }
    }
}
