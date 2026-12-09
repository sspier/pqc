package pqc.kafka.core;

/**
 * Header fields of an envelope.
 *
 * @param headerLength  bytes of authenticated header, including the ML-KEM ciphertext
 * @param payloadLength length of the original plaintext
 */
public record EnvelopeInfo(
        int version,
        KemAlgorithm algorithm,
        byte contentType,
        String keyIdHex,
        int headerLength,
        int payloadLength) {
}
