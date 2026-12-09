package pqc.kafka.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class PqcEncryptionTest {

    @ParameterizedTest
    @EnumSource(KemAlgorithm.class)
    void roundTripForEveryParameterSet(KemAlgorithm algorithm) {
        PqcKeyPair kp = PqcKeys.generate(algorithm);
        byte[] plaintext = "hello, post-quantum kafka".getBytes(StandardCharsets.UTF_8);

        byte[] envelope = new PqcEncryptor(kp.publicKey()).encrypt(plaintext);
        DecryptedPayload result = new PqcDecryptor(List.of(kp.privateKey())).decrypt(envelope);

        assertArrayEquals(plaintext, result.plaintext());
        assertEquals(ContentType.BYTES, result.contentType());
        assertEquals(kp.publicKey().keyIdHex(), result.keyIdHex());
        assertEquals(26 + algorithm.ciphertextLength() + plaintext.length + 16, envelope.length);
    }

    @Test
    void emptyPayloadAndStringContentType() {
        PqcKeyPair kp = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        PqcEncryptor enc = new PqcEncryptor(kp.publicKey());
        PqcDecryptor dec = new PqcDecryptor(List.of(kp.privateKey()));

        assertArrayEquals(new byte[0], dec.decrypt(enc.encrypt(new byte[0])).plaintext());

        DecryptedPayload text = dec.decrypt(enc.encryptString("héllo ✓"));
        assertEquals(ContentType.UTF8_STRING, text.contentType());
        assertEquals("héllo ✓", text.plaintextAsString());
    }

    @Test
    void sameInputEncryptsDifferentlyEachTime() {
        PqcKeyPair kp = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        PqcEncryptor enc = new PqcEncryptor(kp.publicKey());
        byte[] p = "same".getBytes(StandardCharsets.UTF_8);
        assertNotEquals(java.util.Arrays.toString(enc.encrypt(p)), java.util.Arrays.toString(enc.encrypt(p)));
    }

    @Test
    void anyModifiedByteIsRejected() {
        PqcKeyPair kp = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        byte[] envelope = new PqcEncryptor(kp.publicKey()).encrypt("secret".getBytes(StandardCharsets.UTF_8));
        PqcDecryptor dec = new PqcDecryptor(List.of(kp.privateKey()));

        // content type, nonce, KEM ciphertext, AES ciphertext, tag
        int[] positions = {5, 14, 26, 26 + 1088, envelope.length - 1};
        for (int pos : positions) {
            byte[] tampered = envelope.clone();
            tampered[pos] ^= 0x01;
            assertThrows(PqcException.class, () -> dec.decrypt(tampered), "byte " + pos);
        }
    }

    @Test
    void wrongKeyIsRejectedWithClearMessage() {
        PqcKeyPair a = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        PqcKeyPair b = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        byte[] envelope = new PqcEncryptor(a.publicKey()).encrypt(new byte[] {1, 2, 3});

        PqcException e = assertThrows(PqcException.class,
                () -> new PqcDecryptor(List.of(b.privateKey())).decrypt(envelope));
        assertTrue(e.getMessage().contains(a.publicKey().keyIdHex()));
    }

    @Test
    void decryptorPicksKeyByIdDuringRotation() {
        PqcKeyPair oldKey = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        PqcKeyPair newKey = PqcKeys.generate(KemAlgorithm.ML_KEM_1024);
        PqcDecryptor dec = new PqcDecryptor(List.of(oldKey.privateKey(), newKey.privateKey()));

        byte[] e1 = new PqcEncryptor(oldKey.publicKey()).encryptString("old");
        byte[] e2 = new PqcEncryptor(newKey.publicKey()).encryptString("new");
        assertEquals("old", dec.decrypt(e1).plaintextAsString());
        assertEquals("new", dec.decrypt(e2).plaintextAsString());
    }

    @Test
    void inspectAndIsEnvelope() {
        PqcKeyPair kp = PqcKeys.generate(KemAlgorithm.ML_KEM_512);
        byte[] envelope = new PqcEncryptor(kp.publicKey()).encrypt(new byte[100]);

        assertTrue(Envelope.isEnvelope(envelope));
        assertFalse(Envelope.isEnvelope("{\"plain\":\"json\"}".getBytes(StandardCharsets.UTF_8)));
        assertFalse(Envelope.isEnvelope(null));

        EnvelopeInfo info = Envelope.inspect(envelope);
        assertEquals(KemAlgorithm.ML_KEM_512, info.algorithm());
        assertEquals(kp.publicKey().keyIdHex(), info.keyIdHex());
        assertEquals(100, info.payloadLength());

        assertThrows(PqcException.class, () -> Envelope.inspect(java.util.Arrays.copyOf(envelope, 200)));
    }

    @Test
    void pemRoundTripPreservesKeyIdAndWorks(@TempDir Path dir) throws Exception {
        PqcKeyPair kp = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        Path pub = dir.resolve("k.pub.pem");
        Path priv = dir.resolve("k.key.pem");
        PqcKeys.writeKeyPair(kp, pub, priv, false);

        PqcPublicKey loadedPub = PqcKeys.readPublicKey(pub);
        List<PqcPrivateKey> loadedPriv = PqcKeys.readPrivateKeys(priv);
        assertEquals(kp.publicKey().keyIdHex(), loadedPub.keyIdHex());
        assertEquals(kp.publicKey().keyIdHex(), loadedPriv.get(0).keyIdHex());

        byte[] envelope = new PqcEncryptor(loadedPub).encryptString("from disk");
        assertEquals("from disk", new PqcDecryptor(loadedPriv).decrypt(envelope).plaintextAsString());

        assertThrows(FileAlreadyExistsException.class, () -> PqcKeys.writeKeyPair(kp, pub, priv, false));
    }

    @Test
    void multiplePrivateKeysInOnePem() {
        PqcKeyPair a = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        PqcKeyPair b = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        List<PqcPrivateKey> keys = PqcKeys.parsePrivateKeysPem(a.privateKey().toPem() + b.privateKey().toPem());
        assertEquals(2, keys.size());
        assertEquals(b.privateKey().keyIdHex(), keys.get(1).keyIdHex());
    }

    @Test
    void algorithmNames() {
        assertEquals(KemAlgorithm.ML_KEM_768, KemAlgorithm.fromName("ml-kem-768"));
        assertEquals(KemAlgorithm.ML_KEM_1024, KemAlgorithm.fromName("MLKEM1024"));
        assertThrows(IllegalArgumentException.class, () -> KemAlgorithm.fromName("RSA-2048"));
    }
}
