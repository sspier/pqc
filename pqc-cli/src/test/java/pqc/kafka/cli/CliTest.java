package pqc.kafka.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CliTest {

    private static int run(String... args) {
        return PqcCli.commandLine().execute(args);
    }

    @Test
    void keygenEncryptDecryptFiles(@TempDir Path dir) throws Exception {
        String prefix = dir.resolve("orders").toString();
        assertEquals(0, run("keygen", "-o", prefix));

        Path plain = dir.resolve("plain.txt");
        Path enc = dir.resolve("plain.enc");
        Path out = dir.resolve("plain.out");
        Files.writeString(plain, "line one\nline two\n");

        assertEquals(0, run("encrypt", "-p", prefix + ".pub.pem", "-i", plain.toString(), "-o", enc.toString()));
        assertEquals(0, run("inspect", "-i", enc.toString()));
        assertEquals(0, run("decrypt", "-k", prefix + ".key.pem", "-i", enc.toString(), "-o", out.toString()));
        assertEquals(Files.readString(plain), Files.readString(out));
    }

    @Test
    void linesModeRoundTrip(@TempDir Path dir) throws Exception {
        String prefix = dir.resolve("k").toString();
        assertEquals(0, run("keygen", "-o", prefix, "-a", "ML-KEM-1024"));

        Path plain = dir.resolve("msgs.txt");
        Path enc = dir.resolve("msgs.b64");
        Path out = dir.resolve("msgs.out");
        Files.writeString(plain, "{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n", StandardCharsets.UTF_8);

        assertEquals(0, run("encrypt", "--lines", "-p", prefix + ".pub.pem", "-i", plain.toString(), "-o", enc.toString()));
        assertEquals(3, Files.readAllLines(enc).size());
        assertEquals(0, run("decrypt", "--lines", "-k", prefix + ".key.pem", "-i", enc.toString(), "-o", out.toString()));
        assertEquals(Files.readString(plain), Files.readString(out));
    }

    @Test
    void keygenRefusesToOverwrite(@TempDir Path dir) {
        String prefix = dir.resolve("k").toString();
        assertEquals(0, run("keygen", "-o", prefix));
        assertNotEquals(0, run("keygen", "-o", prefix));
        assertEquals(0, run("keygen", "-o", prefix, "--force"));
    }
}
