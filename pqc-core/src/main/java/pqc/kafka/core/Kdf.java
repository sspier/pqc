package pqc.kafka.core;

import java.nio.charset.StandardCharsets;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

final class Kdf {
    static final int AES_KEY_LENGTH = 32;
    private static final byte[] INFO = "pqc-kafka/v1/aes-256-gcm".getBytes(StandardCharsets.US_ASCII);

    private Kdf() {
    }

    static byte[] deriveAesKey(byte[] sharedSecret) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(sharedSecret, null, INFO));
        byte[] key = new byte[AES_KEY_LENGTH];
        hkdf.generateBytes(key, 0, key.length);
        return key;
    }
}
