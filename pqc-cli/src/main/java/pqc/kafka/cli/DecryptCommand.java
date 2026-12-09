package pqc.kafka.cli;

import java.io.BufferedReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.Callable;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pqc.kafka.core.PqcDecryptor;

@Command(name = "decrypt", mixinStandardHelpOptions = true,
        description = "Decrypt envelopes produced by 'pqc encrypt', the HTTP API or the Connect SMT.")
final class DecryptCommand implements Callable<Integer> {

    @Option(names = {"-k", "--private-key"}, required = true,
            description = "Private key PEM file. Repeat to load several keys (key rotation).")
    List<Path> privateKeys;

    @Option(names = {"-i", "--in"}, defaultValue = "-", description = "Input file, or - for stdin (default).")
    String in;

    @Option(names = {"-o", "--out"}, defaultValue = "-", description = "Output file, or - for stdout (default).")
    String out;

    @Option(names = "--base64", description = "Input is base64 text rather than binary.")
    boolean base64;

    @Option(names = "--lines", description = "Input is one base64 envelope per line; writes one plaintext per line.")
    boolean lines;

    @Override
    public Integer call() throws Exception {
        PqcDecryptor decryptor = new PqcDecryptor(Io.loadPrivateKeys(privateKeys));

        if (lines) {
            Base64.Decoder b64 = Base64.getDecoder();
            try (BufferedReader reader = Io.lineReader(in); OutputStream os = Io.openOutput(out)) {
                String line;
                int lineNo = 0;
                while ((line = reader.readLine()) != null) {
                    lineNo++;
                    line = line.strip();
                    if (line.isEmpty()) {
                        continue;
                    }
                    byte[] envelope;
                    try {
                        envelope = b64.decode(line);
                    } catch (IllegalArgumentException e) {
                        throw new IllegalArgumentException("line " + lineNo + " is not valid base64", e);
                    }
                    os.write(decryptor.decrypt(envelope).plaintext());
                    os.write('\n');
                }
            }
            return 0;
        }

        byte[] input = Io.readAll(in);
        byte[] envelope = base64
                ? Base64.getMimeDecoder().decode(new String(input, StandardCharsets.US_ASCII).strip())
                : input;
        Io.writeAll(out, decryptor.decrypt(envelope).plaintext());
        return 0;
    }
}
