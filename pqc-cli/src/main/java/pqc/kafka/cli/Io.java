package pqc.kafka.cli;

import java.io.BufferedReader;
import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import pqc.kafka.core.PqcKeys;
import pqc.kafka.core.PqcPrivateKey;

/** Input/output helpers where "-" means stdin/stdout. */
final class Io {
    static final String STD = "-";

    private Io() {
    }

    static InputStream openInput(String in) throws IOException {
        if (STD.equals(in)) {
            return new FilterInputStream(System.in) {
                @Override
                public void close() {
                    // leave stdin open
                }
            };
        }
        return Files.newInputStream(Path.of(in));
    }

    static OutputStream openOutput(String out) throws IOException {
        if (STD.equals(out)) {
            return new FilterOutputStream(System.out) {
                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    this.out.write(b, off, len);
                }

                @Override
                public void close() throws IOException {
                    flush();
                }
            };
        }
        return Files.newOutputStream(Path.of(out));
    }

    static byte[] readAll(String in) throws IOException {
        try (InputStream is = openInput(in)) {
            return is.readAllBytes();
        }
    }

    static void writeAll(String out, byte[] data) throws IOException {
        try (OutputStream os = openOutput(out)) {
            os.write(data);
        }
    }

    static BufferedReader lineReader(String in) throws IOException {
        return new BufferedReader(new InputStreamReader(openInput(in), StandardCharsets.UTF_8));
    }

    static List<PqcPrivateKey> loadPrivateKeys(List<Path> files) throws IOException {
        List<PqcPrivateKey> keys = new ArrayList<>();
        for (Path f : files) {
            keys.addAll(PqcKeys.readPrivateKeys(f));
        }
        return keys;
    }
}
