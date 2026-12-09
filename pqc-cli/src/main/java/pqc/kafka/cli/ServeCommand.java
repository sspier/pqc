package pqc.kafka.cli;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pqc.kafka.api.ApiServer;
import pqc.kafka.core.PqcDecryptor;
import pqc.kafka.core.PqcKeys;
import pqc.kafka.core.PqcPublicKey;

@Command(name = "serve", mixinStandardHelpOptions = true,
        description = {
                "Run the HTTP API.",
                "Callers authenticate with 'Authorization: Bearer <token>', where the token is read from",
                "the environment variable named by --token-env. A token is required when binding to a",
                "non-loopback address or when decryption is enabled, unless --allow-unauthenticated is given.",
                "The server speaks plain HTTP: put a TLS proxy in front of it for anything but localhost."
        })
final class ServeCommand implements Callable<Integer> {

    @Option(names = {"-p", "--public-key"}, required = true, description = "Public key used by /v1/encrypt.")
    Path publicKey;

    @Option(names = {"-k", "--private-key"},
            description = "Private key(s) for /v1/decrypt. Without one, the decrypt endpoint is disabled.")
    List<Path> privateKeys = new ArrayList<>();

    @Option(names = "--bind", defaultValue = "127.0.0.1", description = "Address to listen on (default: ${DEFAULT-VALUE}).")
    String bind;

    @Option(names = "--port", defaultValue = "8080", description = "Port (default: ${DEFAULT-VALUE}).")
    int port;

    @Option(names = "--token-env", defaultValue = "PQC_API_TOKEN",
            description = "Environment variable holding the bearer token (default: ${DEFAULT-VALUE}).")
    String tokenEnv;

    @Option(names = "--max-body-bytes", defaultValue = "10485760",
            description = "Largest accepted request body (default: ${DEFAULT-VALUE}).")
    int maxBodyBytes;

    @Option(names = "--allow-unauthenticated", description = "Allow running without a token where one is required.")
    boolean allowUnauthenticated;

    @Override
    public Integer call() throws Exception {
        PqcPublicKey pub = PqcKeys.readPublicKey(publicKey);
        PqcDecryptor decryptor = privateKeys.isEmpty() ? null : new PqcDecryptor(Io.loadPrivateKeys(privateKeys));

        String token = System.getenv(tokenEnv);
        if (token != null && token.isBlank()) {
            token = null;
        }
        boolean loopback = InetAddress.getByName(bind).isLoopbackAddress();
        if (token == null && !allowUnauthenticated && (!loopback || decryptor != null)) {
            throw new IllegalArgumentException("set a bearer token in $" + tokenEnv
                    + (loopback ? " (required when decryption is enabled)" : " (required for a non-loopback bind)")
                    + ", or pass --allow-unauthenticated");
        }

        ApiServer server = new ApiServer(new InetSocketAddress(bind, port), pub, decryptor, token, maxBodyBytes);
        server.start();
        CountDownLatch stopped = new CountDownLatch(1);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.close();
            stopped.countDown();
        }));

        System.err.println("pqc API listening on http://" + server.address().getHostString() + ":" + server.address().getPort());
        System.err.println("  encrypt key: " + pub.keyIdHex() + " (" + pub.algorithm() + ")");
        System.err.println("  decrypt:     " + (decryptor == null ? "disabled" : "enabled for " + decryptor.keyIds()));
        System.err.println("  auth:        " + (token == null ? "NONE" : "bearer token from $" + tokenEnv));
        stopped.await();
        return 0;
    }
}
