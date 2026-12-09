package pqc.kafka.cli;

import java.nio.file.Path;
import java.util.concurrent.Callable;

import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import pqc.kafka.core.KemAlgorithm;
import pqc.kafka.core.PqcKeyPair;
import pqc.kafka.core.PqcKeys;

@Command(name = "keygen", mixinStandardHelpOptions = true,
        description = "Generate an ML-KEM key pair as <prefix>.pub.pem and <prefix>.key.pem.")
final class KeygenCommand implements Callable<Integer> {

    @Option(names = {"-a", "--algorithm"}, defaultValue = "ML-KEM-768",
            description = "ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (default: ${DEFAULT-VALUE}).")
    String algorithm;

    @Option(names = {"-o", "--out"}, required = true, paramLabel = "PREFIX",
            description = "Path prefix for the key files, e.g. keys/orders.")
    String prefix;

    @Option(names = "--force", description = "Overwrite existing key files.")
    boolean force;

    @Override
    public Integer call() throws Exception {
        KemAlgorithm alg = KemAlgorithm.fromName(algorithm);
        Path pub = Path.of(prefix + ".pub.pem");
        Path priv = Path.of(prefix + ".key.pem");
        Path parent = pub.toAbsolutePath().getParent();
        if (parent != null) {
            java.nio.file.Files.createDirectories(parent);
        }
        PqcKeyPair kp = PqcKeys.generate(alg);
        try {
            PqcKeys.writeKeyPair(kp, pub, priv, force);
        } catch (java.nio.file.FileAlreadyExistsException e) {
            throw new IllegalStateException(e.getFile() + " already exists (use --force to overwrite)");
        }

        System.err.println("algorithm:   " + alg);
        System.err.println("key id:      " + kp.publicKey().keyIdHex());
        System.err.println("public key:  " + pub.toAbsolutePath());
        System.err.println("private key: " + priv.toAbsolutePath() + "  (keep secret)");
        return 0;
    }
}
