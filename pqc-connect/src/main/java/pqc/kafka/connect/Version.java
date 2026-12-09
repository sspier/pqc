package pqc.kafka.connect;

import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/** The plugin version, taken from the Maven project version at build time. */
final class Version {
    static final String RESOURCE = "/pqc-connect-version.properties";
    private static final String VERSION = load();

    private Version() {
    }

    static String get() {
        return VERSION;
    }

    private static String load() {
        try (InputStream in = Version.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                return "unknown";
            }
            Properties p = new Properties();
            p.load(in);
            return p.getProperty("version", "unknown").trim();
        } catch (IOException e) {
            return "unknown";
        }
    }
}
