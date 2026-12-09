package pqc.kafka.connect;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.apache.kafka.common.config.AbstractConfig;
import org.apache.kafka.common.config.ConfigDef;
import org.apache.kafka.connect.components.Versioned;
import org.apache.kafka.connect.connector.ConnectRecord;
import org.apache.kafka.connect.data.Schema;
import org.apache.kafka.connect.errors.DataException;
import org.apache.kafka.connect.json.JsonConverter;
import org.apache.kafka.connect.transforms.Transformation;

import pqc.kafka.core.ContentType;
import pqc.kafka.core.PqcEncryptor;
import pqc.kafka.core.PqcException;

/**
 * Encrypts the whole record value ({@code PqcEncrypt$Value}) or key ({@code PqcEncrypt$Key}) into a
 * PQC envelope, and sets the schema to optional bytes. Use {@code ByteArrayConverter} for the
 * encrypted side.
 *
 * <ul>
 *   <li>byte[] / ByteBuffer: encrypted as-is.</li>
 *   <li>String: encrypted as UTF-8.</li>
 *   <li>Struct, Map, List, numbers and so on: serialized with JsonConverter (schema + payload) so
 *       {@link PqcDecrypt} can rebuild the original value and schema.</li>
 *   <li>null (tombstones): passed through unchanged.</li>
 * </ul>
 */
public abstract class PqcEncrypt<R extends ConnectRecord<R>> implements Transformation<R>, Versioned {

    public static final String PUBLIC_KEY_PATH_CONFIG = "public.key.path";
    public static final String PUBLIC_KEY_PEM_CONFIG = "public.key.pem";

    public static final ConfigDef CONFIG_DEF = new ConfigDef()
            .define(PUBLIC_KEY_PATH_CONFIG, ConfigDef.Type.STRING, null, ConfigDef.Importance.HIGH,
                    "Path, on every Connect worker, to the recipient ML-KEM public key (PEM). "
                            + "Set this or " + PUBLIC_KEY_PEM_CONFIG + ".")
            .define(PUBLIC_KEY_PEM_CONFIG, ConfigDef.Type.STRING, null, ConfigDef.Importance.HIGH,
                    "The recipient ML-KEM public key as PEM text. Set this or " + PUBLIC_KEY_PATH_CONFIG + ".");

    private PqcEncryptor encryptor;
    private JsonConverter json;

    @Override
    public void configure(Map<String, ?> props) {
        AbstractConfig config = new AbstractConfig(CONFIG_DEF, props);
        encryptor = new PqcEncryptor(Support.loadPublicKey(config, PUBLIC_KEY_PATH_CONFIG, PUBLIC_KEY_PEM_CONFIG));
        json = Support.jsonConverter(isKey());
    }

    @Override
    public R apply(R record) {
        Object value = operatingValue(record);
        if (value == null) {
            return record;
        }

        byte[] plaintext = Support.bytesOf(value);
        byte contentType = ContentType.BYTES;
        if (plaintext == null) {
            if (value instanceof String) {
                plaintext = ((String) value).getBytes(StandardCharsets.UTF_8);
                contentType = ContentType.UTF8_STRING;
            } else {
                plaintext = json.fromConnectData(record.topic(), operatingSchema(record), value);
                contentType = ContentType.CONNECT_JSON;
            }
        }

        byte[] envelope;
        try {
            envelope = encryptor.encrypt(plaintext, contentType);
        } catch (PqcException e) {
            throw new DataException("PQC encryption failed for record in topic " + record.topic() + ": " + e.getMessage(), e);
        }
        return newRecord(record, Schema.OPTIONAL_BYTES_SCHEMA, envelope);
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

    protected abstract Schema operatingSchema(R record);

    protected abstract Object operatingValue(R record);

    protected abstract R newRecord(R record, Schema schema, Object value);

    /** Encrypts the record key. Note: this breaks key-based partitioning and log compaction. */
    public static class Key<R extends ConnectRecord<R>> extends PqcEncrypt<R> {
        @Override
        protected boolean isKey() {
            return true;
        }

        @Override
        protected Schema operatingSchema(R record) {
            return record.keySchema();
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

    /** Encrypts the record value. */
    public static class Value<R extends ConnectRecord<R>> extends PqcEncrypt<R> {
        @Override
        protected boolean isKey() {
            return false;
        }

        @Override
        protected Schema operatingSchema(R record) {
            return record.valueSchema();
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
