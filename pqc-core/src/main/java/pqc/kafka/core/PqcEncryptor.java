package pqc.kafka.core;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;

/**
 * Encrypts payloads to an ML-KEM public key. Every call runs a fresh ML-KEM encapsulation, so each
 * message gets its own AES-256 key. Thread-safe.
 */
public final class PqcEncryptor {
    private final PqcPublicKey publicKey;
    private final byte[] keyId;
    private final SecureRandom random;

    public PqcEncryptor(PqcPublicKey publicKey) {
        this(publicKey, new SecureRandom());
    }

    public PqcEncryptor(PqcPublicKey publicKey, SecureRandom random) {
        this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
        this.keyId = publicKey.keyId();
        this.random = Objects.requireNonNull(random, "random");
    }

    public PqcPublicKey publicKey() {
        return publicKey;
    }

    public byte[] encrypt(byte[] plaintext) {
        return encrypt(plaintext, ContentType.BYTES);
    }

    public byte[] encryptString(String plaintext) {
        return encrypt(plaintext.getBytes(StandardCharsets.UTF_8), ContentType.UTF8_STRING);
    }

    public byte[] encrypt(byte[] plaintext, byte contentType) {
        Objects.requireNonNull(plaintext, "plaintext");
        KemAlgorithm algorithm = publicKey.algorithm();

        SecretWithEncapsulation kem = new MLKEMGenerator(random).generateEncapsulated(publicKey.parameters());
        byte[] secret = kem.getSecret();
        byte[] kemCiphertext = kem.getEncapsulation();
        byte[] aesKey = null;
        try {
            if (kemCiphertext.length != algorithm.ciphertextLength()) {
                throw new PqcException("unexpected ML-KEM ciphertext length " + kemCiphertext.length);
            }
            int headerLength = Envelope.OFFSET_KEM_CIPHERTEXT + kemCiphertext.length;
            byte[] out = new byte[headerLength + plaintext.length + Envelope.TAG_LENGTH];

            System.arraycopy(Envelope.MAGIC, 0, out, 0, Envelope.MAGIC.length);
            out[Envelope.OFFSET_VERSION] = Envelope.VERSION_1;
            out[Envelope.OFFSET_ALGORITHM] = algorithm.id();
            out[Envelope.OFFSET_CONTENT_TYPE] = contentType;
            System.arraycopy(keyId, 0, out, Envelope.OFFSET_KEY_ID, keyId.length);
            byte[] nonce = new byte[Envelope.NONCE_LENGTH];
            random.nextBytes(nonce);
            System.arraycopy(nonce, 0, out, Envelope.OFFSET_NONCE, nonce.length);
            System.arraycopy(kemCiphertext, 0, out, Envelope.OFFSET_KEM_CIPHERTEXT, kemCiphertext.length);

            aesKey = Kdf.deriveAesKey(secret);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(Envelope.TAG_LENGTH * 8, nonce));
            cipher.updateAAD(out, 0, headerLength);
            int written = cipher.doFinal(plaintext, 0, plaintext.length, out, headerLength);
            if (written != plaintext.length + Envelope.TAG_LENGTH) {
                throw new PqcException("unexpected AES-GCM output length " + written);
            }
            return out;
        } catch (GeneralSecurityException e) {
            throw new PqcException("encryption failed: " + e.getMessage(), e);
        } finally {
            Arrays.fill(secret, (byte) 0);
            if (aesKey != null) {
                Arrays.fill(aesKey, (byte) 0);
            }
        }
    }
}
