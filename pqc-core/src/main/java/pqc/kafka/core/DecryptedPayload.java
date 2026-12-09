package pqc.kafka.core;

import java.nio.charset.StandardCharsets;

/**
 * @param contentType see {@link ContentType}
 * @param keyIdHex    id of the key that decrypted it
 */
public record DecryptedPayload(byte contentType, byte[] plaintext, String keyIdHex) {

    public String plaintextAsString() {
        return new String(plaintext, StandardCharsets.UTF_8);
    }
}
