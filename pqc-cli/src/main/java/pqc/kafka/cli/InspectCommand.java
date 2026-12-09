package pqc.kafka.cli;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.Callable;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pqc.kafka.core.ContentType;
import pqc.kafka.core.Envelope;
import pqc.kafka.core.EnvelopeInfo;

@Command(name = "inspect", mixinStandardHelpOptions = true,
        description = "Show an envelope's header (algorithm, key id, sizes) without decrypting it.")
final class InspectCommand implements Callable<Integer> {

    @Option(names = {"-i", "--in"}, defaultValue = "-", description = "Input file, or - for stdin (default).")
    String in;

    @Option(names = "--base64", description = "Input is base64 text rather than binary.")
    boolean base64;

    @Override
    public Integer call() throws Exception {
        byte[] input = Io.readAll(in);
        byte[] envelope = base64
                ? Base64.getMimeDecoder().decode(new String(input, StandardCharsets.US_ASCII).strip())
                : input;
        EnvelopeInfo info = Envelope.inspect(envelope);
        System.out.println("version:        " + info.version());
        System.out.println("algorithm:      " + info.algorithm() + " + HKDF-SHA256 + AES-256-GCM");
        System.out.println("key id:         " + info.keyIdHex());
        System.out.println("content type:   " + ContentType.name(info.contentType()));
        System.out.println("payload bytes:  " + info.payloadLength());
        System.out.println("envelope bytes: " + envelope.length
                + " (overhead " + (envelope.length - info.payloadLength()) + ")");
        return 0;
    }
}
