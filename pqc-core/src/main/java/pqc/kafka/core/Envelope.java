package pqc.kafka.core;

import java.util.HexFormat;

/**
 * The binary envelope format (version 1). All multi-byte fields are raw bytes; there are no
 * variable-length integers because the ML-KEM ciphertext length is fixed by the algorithm id.
 *
 * <pre>
 * offset  length  field
 * 0       3       magic "PQC" (0x50 0x51 0x43)
 * 3       1       version (0x01)
 * 4       1       KEM algorithm id (1 = ML-KEM-512, 2 = ML-KEM-768, 3 = ML-KEM-1024)
 * 5       1       content type (see {@link ContentType})
 * 6       8       recipient key id (SHA-256(SubjectPublicKeyInfo)[0..8])
 * 14      12      AES-GCM nonce
 * 26      n       ML-KEM ciphertext (768 / 1088 / 1568 bytes)
 * 26+n    m+16    AES-256-GCM ciphertext of the m-byte plaintext, followed by the 16-byte tag
 * </pre>
 *
 * The AES key is HKDF-SHA256(ikm = ML-KEM shared secret, salt = none, info = "pqc-kafka/v1/aes-256-gcm").
 * The whole header (bytes 0 .. 26+n) is authenticated as GCM associated data, so tampering with
 * any field, including the content type and key id, makes decryption fail.
 */
public final class Envelope {
    public static final byte VERSION_1 = 1;

    static final byte[] MAGIC = {0x50, 0x51, 0x43};
    static final int OFFSET_VERSION = 3;
    static final int OFFSET_ALGORITHM = 4;
    static final int OFFSET_CONTENT_TYPE = 5;
    static final int OFFSET_KEY_ID = 6;
    static final int OFFSET_NONCE = OFFSET_KEY_ID + PqcPublicKey.KEY_ID_LENGTH; // 14
    static final int NONCE_LENGTH = 12;
    static final int OFFSET_KEM_CIPHERTEXT = OFFSET_NONCE + NONCE_LENGTH; // 26
    static final int TAG_LENGTH = 16;

    private Envelope() {
    }

    /** Cheap check of the magic bytes and version: true when the data looks like an envelope. */
    public static boolean isEnvelope(byte[] data) {
        if (data == null || data.length < OFFSET_KEM_CIPHERTEXT + TAG_LENGTH) {
            return false;
        }
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) {
                return false;
            }
        }
        return data[OFFSET_VERSION] == VERSION_1;
    }

    /** Parses and validates the header without decrypting anything. */
    public static EnvelopeInfo inspect(byte[] data) {
        if (data == null || data.length < OFFSET_KEM_CIPHERTEXT + TAG_LENGTH) {
            throw new PqcException("data is too short to be a PQC envelope");
        }
        for (int i = 0; i < MAGIC.length; i++) {
            if (data[i] != MAGIC[i]) {
                throw new PqcException("not a PQC envelope (bad magic bytes)");
            }
        }
        if (data[OFFSET_VERSION] != VERSION_1) {
            throw new PqcException("unsupported envelope version " + (data[OFFSET_VERSION] & 0xff));
        }
        KemAlgorithm algorithm = KemAlgorithm.fromId(data[OFFSET_ALGORITHM]);
        int headerLength = OFFSET_KEM_CIPHERTEXT + algorithm.ciphertextLength();
        if (data.length < headerLength + TAG_LENGTH) {
            throw new PqcException("truncated PQC envelope");
        }
        String keyId = HexFormat.of().formatHex(data, OFFSET_KEY_ID, OFFSET_NONCE);
        return new EnvelopeInfo(
                VERSION_1,
                algorithm,
                data[OFFSET_CONTENT_TYPE],
                keyId,
                headerLength,
                data.length - headerLength - TAG_LENGTH);
    }
}
