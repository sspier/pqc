package pqc.kafka.connect;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.connect.data.Schema;
import org.apache.kafka.connect.data.SchemaBuilder;
import org.apache.kafka.connect.data.Struct;
import org.apache.kafka.connect.errors.DataException;
import org.apache.kafka.connect.source.SourceRecord;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import pqc.kafka.core.Envelope;
import pqc.kafka.core.KemAlgorithm;
import pqc.kafka.core.PqcKeyPair;
import pqc.kafka.core.PqcKeys;

class PqcTransformTest {
    private static final String TOPIC = "orders";

    @TempDir
    Path dir;

    private PqcKeyPair keys;
    private PqcEncrypt<SourceRecord> encrypt;
    private PqcDecrypt<SourceRecord> decrypt;

    @BeforeEach
    void setUp() throws Exception {
        keys = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        Path pub = dir.resolve("k.pub.pem");
        Path priv = dir.resolve("k.key.pem");
        PqcKeys.writeKeyPair(keys, pub, priv, false);

        encrypt = new PqcEncrypt.Value<>();
        encrypt.configure(Map.of(PqcEncrypt.PUBLIC_KEY_PATH_CONFIG, pub.toString()));
        decrypt = new PqcDecrypt.Value<>();
        decrypt.configure(Map.of(PqcDecrypt.PRIVATE_KEY_PATHS_CONFIG, priv.toString()));
    }

    @AfterEach
    void tearDown() {
        encrypt.close();
        decrypt.close();
    }

    private static SourceRecord record(Schema schema, Object value) {
        return new SourceRecord(null, null, TOPIC, 0, Schema.STRING_SCHEMA, "key-1", schema, value);
    }

    private SourceRecord roundTrip(SourceRecord original) {
        SourceRecord encrypted = encrypt.apply(original);
        assertEquals(Schema.OPTIONAL_BYTES_SCHEMA, encrypted.valueSchema());
        assertTrue(Envelope.isEnvelope((byte[]) encrypted.value()));
        assertEquals("key-1", encrypted.key(), "key must be untouched");
        return decrypt.apply(encrypted);
    }

    @Test
    void structWithSchema() {
        Schema schema = SchemaBuilder.struct().name("Order")
                .field("id", Schema.INT64_SCHEMA)
                .field("customer", Schema.STRING_SCHEMA)
                .field("note", Schema.OPTIONAL_STRING_SCHEMA)
                .build();
        Struct order = new Struct(schema).put("id", 42L).put("customer", "Ada").put("note", null);

        SourceRecord out = roundTrip(record(schema, order));
        Struct restored = (Struct) out.value();
        assertEquals("Order", out.valueSchema().name());
        assertEquals(42L, restored.getInt64("id"));
        assertEquals("Ada", restored.getString("customer"));
        assertNull(restored.getString("note"));
    }

    @Test
    void schemalessMap() {
        Map<String, Object> value = new HashMap<>();
        value.put("event", "click");
        value.put("count", 3L);

        SourceRecord out = roundTrip(record(null, value));
        assertEquals(value, out.value());
    }

    @Test
    void stringAndBytes() {
        assertEquals("plain text", roundTrip(record(Schema.STRING_SCHEMA, "plain text")).value());

        byte[] bytes = {1, 2, 3, 4};
        assertArrayEquals(bytes, (byte[]) roundTrip(record(Schema.BYTES_SCHEMA, bytes)).value());
    }

    @Test
    void tombstonesPassThrough() {
        SourceRecord tombstone = record(null, null);
        assertSame(tombstone, encrypt.apply(tombstone));
        assertSame(tombstone, decrypt.apply(tombstone));
    }

    @Test
    void unencryptedRecordsFailOrPassThrough() {
        SourceRecord plain = record(Schema.BYTES_SCHEMA, "not encrypted".getBytes());
        assertThrows(DataException.class, () -> decrypt.apply(plain));

        PqcDecrypt<SourceRecord> lenient = new PqcDecrypt.Value<>();
        lenient.configure(Map.of(
                PqcDecrypt.PRIVATE_KEY_PEM_CONFIG, keys.privateKey().toPem(),
                PqcDecrypt.ON_UNENCRYPTED_CONFIG, "passthrough"));
        assertSame(plain, lenient.apply(plain));
    }

    @Test
    void wrongKeyFails() {
        PqcKeyPair other = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        PqcDecrypt<SourceRecord> wrong = new PqcDecrypt.Value<>();
        wrong.configure(Map.of(PqcDecrypt.PRIVATE_KEY_PEM_CONFIG, other.privateKey().toPem()));

        SourceRecord encrypted = encrypt.apply(record(Schema.STRING_SCHEMA, "x"));
        assertThrows(DataException.class, () -> wrong.apply(encrypted));
    }

    @Test
    void keyTransform() {
        PqcEncrypt<SourceRecord> encKey = new PqcEncrypt.Key<>();
        encKey.configure(Map.of(PqcEncrypt.PUBLIC_KEY_PEM_CONFIG, keys.publicKey().toPem()));
        PqcDecrypt<SourceRecord> decKey = new PqcDecrypt.Key<>();
        decKey.configure(Map.of(PqcDecrypt.PRIVATE_KEY_PEM_CONFIG, keys.privateKey().toPem()));

        SourceRecord original = record(Schema.STRING_SCHEMA, "value");
        SourceRecord encrypted = encKey.apply(original);
        assertTrue(Envelope.isEnvelope((byte[]) encrypted.key()));
        assertEquals("value", encrypted.value());
        assertEquals("key-1", decKey.apply(encrypted).key());
    }

    @Test
    void reportsProjectVersion() {
        String expected = System.getProperty("pqc.expected.version");
        assertTrue(expected != null && !expected.isBlank(), "pqc.expected.version not set by the build");
        assertEquals(expected, new PqcEncrypt.Value<SourceRecord>().version());
        assertEquals(expected, new PqcEncrypt.Key<SourceRecord>().version());
        assertEquals(expected, new PqcDecrypt.Value<SourceRecord>().version());
        assertEquals(expected, new PqcDecrypt.Key<SourceRecord>().version());
    }

    @Test
    void configValidation() {
        PqcEncrypt<SourceRecord> e = new PqcEncrypt.Value<>();
        assertThrows(ConfigException.class, () -> e.configure(Map.of()));
        assertThrows(ConfigException.class, () -> e.configure(Map.of(
                PqcEncrypt.PUBLIC_KEY_PATH_CONFIG, "a", PqcEncrypt.PUBLIC_KEY_PEM_CONFIG, "b")));

        PqcDecrypt<SourceRecord> d = new PqcDecrypt.Value<>();
        assertThrows(ConfigException.class, () -> d.configure(Map.of()));
        assertThrows(ConfigException.class, () -> d.configure(Map.of(
                PqcDecrypt.PRIVATE_KEY_PATHS_CONFIG, List.of(dir.resolve("missing.pem").toString()))));
    }
}
