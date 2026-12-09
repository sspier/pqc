package pqc.kafka.core;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;

import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;

/**
 * An ML-KEM public (encapsulation) key. Its key id is the first 8 bytes of SHA-256 over the
 * SubjectPublicKeyInfo DER encoding; envelopes carry it so decryptors can pick the right private key.
 */
public final class PqcPublicKey {
    static final int KEY_ID_LENGTH = 8;

    private final KemAlgorithm algorithm;
    private final MLKEMPublicKeyParameters parameters;
    private final byte[] encoded;
    private final byte[] keyId;

    PqcPublicKey(MLKEMPublicKeyParameters parameters) {
        this.parameters = parameters;
        this.algorithm = KemAlgorithm.fromParameters(parameters.getParameters());
        this.encoded = PqcKeys.encodeSpki(parameters);
        this.keyId = computeKeyId(encoded);
    }

    public KemAlgorithm algorithm() {
        return algorithm;
    }

    public byte[] keyId() {
        return keyId.clone();
    }

    public String keyIdHex() {
        return HexFormat.of().formatHex(keyId);
    }

    /** SubjectPublicKeyInfo DER encoding. */
    public byte[] encoded() {
        return encoded.clone();
    }

    public String toPem() {
        return Pem.encode("PUBLIC KEY", encoded);
    }

    MLKEMPublicKeyParameters parameters() {
        return parameters;
    }

    private static byte[] computeKeyId(byte[] spki) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(spki);
            return Arrays.copyOf(digest, KEY_ID_LENGTH);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    @Override
    public String toString() {
        return algorithm + " public key " + keyIdHex();
    }
}
