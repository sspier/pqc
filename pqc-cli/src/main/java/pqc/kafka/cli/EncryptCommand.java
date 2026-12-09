package pqc.kafka.cli;

import java.io.BufferedReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.concurrent.Callable;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pqc.kafka.core.PqcEncryptor;
import pqc.kafka.core.PqcKeys;

@Command(name = "encrypt", mixinStandardHelpOptions = true,
        description = {
                "Encrypt a payload to an ML-KEM public key.",
                "With --lines each input line becomes one base64 envelope per output line, which suits",
                "kafka-console-producer and kcat pipelines."
        })
final class EncryptCommand implements Callable<Integer> {

    @Option(names = {"-p", "--public-key"}, required = true, description = "Recipient public key (PEM).")
    Path publicKey;

    @Option(names = {"-i", "--in"}, defaultValue = "-", description = "Input file, or - for stdin (default).")
    String in;

    @Option(names = {"-o", "--out"}, defaultValue = "-", description = "Output file, or - for stdout (default).")
    String out;

    @Option(names = "--base64", description = "Write the envelope as base64 text instead of binary.")
    boolean base64;

    @Option(names = "--lines", description = "Encrypt each line separately (UTF-8); output is base64, one per line.")
    boolean lines;

    @Override
    public Integer call() throws Exception {
        PqcEncryptor encryptor = new PqcEncryptor(PqcKeys.readPublicKey(publicKey));
        Base64.Encoder b64 = Base64.getEncoder();

        if (lines) {
            try (BufferedReader reader = Io.lineReader(in); OutputStream os = Io.openOutput(out)) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String encoded = b64.encodeToString(encryptor.encryptString(line));
                    os.write((encoded + "\n").getBytes(StandardCharsets.US_ASCII));
                }
            }
            return 0;
        }

        byte[] envelope = encryptor.encrypt(Io.readAll(in));
        if (base64) {
            Io.writeAll(out, (b64.encodeToString(envelope) + "\n").getBytes(StandardCharsets.US_ASCII));
        } else {
            Io.writeAll(out, envelope);
        }
        return 0;
    }
}
