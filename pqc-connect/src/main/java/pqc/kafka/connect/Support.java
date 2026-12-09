package pqc.kafka.connect;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.kafka.common.config.AbstractConfig;
import org.apache.kafka.common.config.ConfigException;
import org.apache.kafka.common.config.types.Password;
import org.apache.kafka.connect.json.JsonConverter;

import pqc.kafka.core.PqcException;
import pqc.kafka.core.PqcKeys;
import pqc.kafka.core.PqcPrivateKey;
import pqc.kafka.core.PqcPublicKey;

/** Shared helpers for the transforms. */
final class Support {
    private Support() {
    }

    static PqcPublicKey loadPublicKey(AbstractConfig config, String pathKey, String pemKey) {
        String path = blankToNull(config.getString(pathKey));
        String pem = blankToNull(config.getString(pemKey));
        if ((path == null) == (pem == null)) {
            throw new ConfigException("exactly one of '" + pathKey + "' or '" + pemKey + "' must be set");
        }
        try {
            return pem != null ? PqcKeys.parsePublicKeyPem(pem) : PqcKeys.readPublicKey(Path.of(path));
        } catch (IOException | PqcException e) {
            throw new ConfigException("could not load PQC public key: " + e.getMessage());
        }
    }

    static List<PqcPrivateKey> loadPrivateKeys(AbstractConfig config, String pathsKey, String pemKey) {
        List<PqcPrivateKey> keys = new ArrayList<>();
        try {
            for (String path : config.getList(pathsKey)) {
                if (!path.isBlank()) {
                    keys.addAll(PqcKeys.readPrivateKeys(Path.of(path.trim())));
                }
            }
            Password pem = config.getPassword(pemKey);
            if (pem != null && blankToNull(pem.value()) != null) {
                keys.addAll(PqcKeys.parsePrivateKeysPem(pem.value()));
            }
        } catch (IOException | PqcException e) {
            throw new ConfigException("could not load PQC private key: " + e.getMessage());
        }
        if (keys.isEmpty()) {
            throw new ConfigException("set '" + pathsKey + "' and/or '" + pemKey + "' to at least one private key");
        }
        return keys;
    }

    /** JsonConverter with embedded schemas, used to carry structured Connect data inside an envelope. */
    static JsonConverter jsonConverter(boolean isKey) {
        JsonConverter converter = new JsonConverter();
        converter.configure(Map.of("schemas.enable", "true"), isKey);
        return converter;
    }

    /** Returns the bytes of a byte[] or ByteBuffer value, or null for any other type. */
    static byte[] bytesOf(Object value) {
        if (value instanceof byte[]) {
            return (byte[]) value;
        }
        if (value instanceof ByteBuffer) {
            ByteBuffer dup = ((ByteBuffer) value).duplicate();
            byte[] b = new byte[dup.remaining()];
            dup.get(b);
            return b;
        }
        return null;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
