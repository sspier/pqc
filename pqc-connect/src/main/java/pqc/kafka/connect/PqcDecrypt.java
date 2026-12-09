package pqc.kafka.connect;

import java.util.Collections;
import java.util.Map;

import org.apache.kafka.common.config.AbstractConfig;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.connect.components.Versioned;
import org.apache.kafka.connect.connector.ConnectRecord;
import org.apache.kafka.connect.data.Schema;
import org.apache.kafka.connect.data.SchemaAndValue;
import org.apache.kafka.connect.errors.DataException;
import org.apache.kafka.connect.json.JsonConverter;
import org.apache.kafka.connect.transforms.Transformation;

import pqc.kafka.core.ContentType;
import pqc.kafka.core.DecryptedPayload;
import pqc.kafka.core.Envelope;
import pqc.kafka.core.PqcDecryptor;
import pqc.kafka.core.PqcException;

/**
 * Reverses {@link PqcEncrypt}: decrypts the record value ({@code PqcDecrypt$Value}) or key
 * ({@code PqcDecrypt$Key}) and restores its original type and schema. Use {@code ByteArrayConverter}
 * for the encrypted side.
 */
public abstract class PqcDecrypt<R extends ConnectRecord<R>> implements Transformation<R>, Versioned {

    public static final String PRIVATE_KEY_PATHS_CONFIG = "private.key.paths";
    public static final String PRIVATE_KEY_PEM_CONFIG = "private.key.pem";
    public static final String ON_UNENCRYPTED_CONFIG = "on.unencrypted";

    public static final String ON_UNENCRYPTED_FAIL = "fail";
    public static final String ON_UNENCRYPTED_PASSTHROUGH = "passthrough";

    public static final ConfigDef CONFIG_DEF = new ConfigDef()
            .define(PRIVATE_KEY_PATHS_CONFIG, ConfigDef.Type.LIST, Collections.emptyList(), ConfigDef.Importance.HIGH,
                    "Comma-separated paths, on every Connect worker, to ML-KEM private key PEM files. "
                            + "Several keys may be loaded for rotation; each envelope names the key it needs.")
            .define(PRIVATE_KEY_PEM_CONFIG, ConfigDef.Type.PASSWORD, null, ConfigDef.Importance.HIGH,
                    "Private key PEM text (one or more blocks). Best supplied through a ConfigProvider, "
                            + "e.g. ${file:/secrets/pqc.properties:private.key.pem}.")
            .define(ON_UNENCRYPTED_CONFIG, ConfigDef.Type.STRING, ON_UNENCRYPTED_FAIL,
                    ConfigDef.ValidString.in(ON_UNENCRYPTED_FAIL, ON_UNENCRYPTED_PASSTHROUGH),
                    ConfigDef.Importance.MEDIUM,
                    "What to do with a record that is not a PQC envelope: 'fail' (default) or 'passthrough'. "
                            + "Envelopes that fail to decrypt always fail.");

    private PqcDecryptor decryptor;
    private JsonConverter json;
    private boolean passthrough;

    @Override
    public void configure(Map<String, ?> props) {
        AbstractConfig config = new AbstractConfig(CONFIG_DEF, props);
        decryptor = new PqcDecryptor(Support.loadPrivateKeys(config, PRIVATE_KEY_PATHS_CONFIG, PRIVATE_KEY_PEM_CONFIG));
        passthrough = ON_UNENCRYPTED_PASSTHROUGH.equals(config.getString(ON_UNENCRYPTED_CONFIG));
        json = Support.jsonConverter(isKey());
    }

    @Override
    public R apply(R record) {
        Object value = operatingValue(record);
        if (value == null) {
            return record;
        }

        byte[] data = Support.bytesOf(value);
        if (data == null || !Envelope.isEnvelope(data)) {
            if (passthrough) {
                return record;
            }
            throw new DataException("record " + (isKey() ? "key" : "value") + " in topic " + record.topic()
                    + " is not a PQC envelope (set " + ON_UNENCRYPTED_CONFIG + "=passthrough to allow this)");
        }

        DecryptedPayload payload;
        try {
            payload = decryptor.decrypt(data);
        } catch (PqcException e) {
            throw new DataException("PQC decryption failed for record in topic " + record.topic() + ": " + e.getMessage(), e);
        }

        switch (payload.contentType()) {
            case ContentType.BYTES:
                return newRecord(record, Schema.OPTIONAL_BYTES_SCHEMA, payload.plaintext());
            case ContentType.UTF8_STRING:
                return newRecord(record, Schema.OPTIONAL_STRING_SCHEMA, payload.plaintextAsString());
            case ContentType.CONNECT_JSON:
                SchemaAndValue restored = json.toConnectData(record.topic(), payload.plaintext());
                return newRecord(record, restored.schema(), restored.value());
            default:
                throw new DataException("unknown content type " + ContentType.name(payload.contentType())
                        + " in PQC envelope from topic " + record.topic());
        }
    }

    @Override
    public String version() {
        return Version.get();
    }

    @Override
    public ConfigDef config() {
        return CONFIG_DEF;
    }

    @Override
    public void close() {
    }

    protected abstract boolean isKey();

    protected abstract Object operatingValue(R record);

    protected abstract R newRecord(R record, Schema schema, Object value);

    /** Decrypts the record key. */
    public static class Key<R extends ConnectRecord<R>> extends PqcDecrypt<R> {
        @Override
        protected boolean isKey() {
            return true;
        }

        @Override
        protected Object operatingValue(R record) {
            return record.key();
        }

        @Override
        protected R newRecord(R record, Schema schema, Object value) {
            return record.newRecord(record.topic(), record.kafkaPartition(), schema, value,
                    record.valueSchema(), record.value(), record.timestamp());
        }
    }

    /** Decrypts the record value. */
    public static class Value<R extends ConnectRecord<R>> extends PqcDecrypt<R> {
        @Override
        protected boolean isKey() {
            return false;
        }

        @Override
        protected Object operatingValue(R record) {
            return record.value();
        }

        @Override
        protected R newRecord(R record, Schema schema, Object value) {
            return record.newRecord(record.topic(), record.kafkaPartition(), record.keySchema(), record.key(),
                    schema, value, record.timestamp());
        }
    }
}
