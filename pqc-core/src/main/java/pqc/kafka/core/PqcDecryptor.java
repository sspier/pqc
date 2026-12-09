package pqc.kafka.core;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;

/**
 * Decrypts envelopes with one or more private keys. The key is chosen by the key id in the envelope
 * header, so old and new keys can be loaded together during key rotation. Thread-safe.
 */
public final class PqcDecryptor {
    private final Map<String, PqcPrivateKey> keys;

    public PqcDecryptor(Collection<PqcPrivateKey> privateKeys) {
        if (privateKeys == null || privateKeys.isEmpty()) {
            throw new IllegalArgumentException("at least one private key is required");
        }
        Map<String, PqcPrivateKey> map = new LinkedHashMap<>();
        for (PqcPrivateKey k : privateKeys) {
            map.put(k.keyIdHex(), k);
        }
        this.keys = Collections.unmodifiableMap(map);
    }

    public Set<String> keyIds() {
        return keys.keySet();
    }

    public DecryptedPayload decrypt(byte[] envelope) {
        EnvelopeInfo info = Envelope.inspect(envelope);
        PqcPrivateKey key = keys.get(info.keyIdHex());
        if (key == null) {
            throw new PqcException("no private key loaded for key id " + info.keyIdHex()
                    + " (loaded: " + String.join(", ", keys.keySet()) + ")");
        }
        if (key.algorithm() != info.algorithm()) {
            throw new PqcException("envelope algorithm " + info.algorithm()
                    + " does not match key " + key.keyIdHex() + " (" + key.algorithm() + ")");
        }

        int headerLength = info.headerLength();
        byte[] kemCiphertext = Arrays.copyOfRange(envelope, Envelope.OFFSET_KEM_CIPHERTEXT, headerLength);
        byte[] secret = new MLKEMExtractor(key.parameters()).extractSecret(kemCiphertext);
        byte[] aesKey = null;
        try {
            aesKey = Kdf.deriveAesKey(secret);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(Envelope.TAG_LENGTH * 8, envelope, Envelope.OFFSET_NONCE, Envelope.NONCE_LENGTH));
            cipher.updateAAD(envelope, 0, headerLength);
            byte[] plaintext = cipher.doFinal(envelope, headerLength, envelope.length - headerLength);
            return new DecryptedPayload(info.contentType(), plaintext, info.keyIdHex());
        } catch (AEADBadTagException e) {
            throw new PqcException("authentication failed: the envelope was modified or was not encrypted to key "
                    + info.keyIdHex(), e);
        } catch (GeneralSecurityException e) {
            throw new PqcException("decryption failed: " + e.getMessage(), e);
        } finally {
            Arrays.fill(secret, (byte) 0);
            if (aesKey != null) {
                Arrays.fill(aesKey, (byte) 0);
            }
        }
    }
}
