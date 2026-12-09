package pqc.kafka.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPublicKeyParameters;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.util.SubjectPublicKeyInfoFactory;

/**
 * Generating, encoding and loading ML-KEM keys. Keys use the standard encodings: public keys as
 * SubjectPublicKeyInfo ("PUBLIC KEY" PEM) and private keys as PKCS#8 ("PRIVATE KEY" PEM).
 */
public final class PqcKeys {
    private PqcKeys() {
    }

    public static PqcKeyPair generate(KemAlgorithm algorithm) {
        return generate(algorithm, new SecureRandom());
    }

    public static PqcKeyPair generate(KemAlgorithm algorithm, SecureRandom random) {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(random, algorithm.parameters()));
        AsymmetricCipherKeyPair kp = generator.generateKeyPair();
        PqcPrivateKey privateKey = new PqcPrivateKey((MLKEMPrivateKeyParameters) kp.getPrivate());
        return new PqcKeyPair(privateKey.publicKey(), privateKey);
    }

    // ---- parsing -------------------------------------------------------------------------------

    public static PqcPublicKey parsePublicKeyPem(String pem) {
        List<byte[]> blocks = Pem.decodeAll(pem, "PUBLIC KEY");
        if (blocks.size() != 1) {
            throw new PqcException("expected exactly one PUBLIC KEY PEM block, found " + blocks.size());
        }
        return decodePublicKey(blocks.get(0));
    }

    public static PqcPublicKey decodePublicKey(byte[] spki) {
        AsymmetricKeyParameter key;
        try {
            key = PublicKeyFactory.createKey(spki);
        } catch (IOException | RuntimeException e) {
            throw new PqcException("could not decode public key: " + e.getMessage(), e);
        }
        if (!(key instanceof MLKEMPublicKeyParameters)) {
            throw new PqcException("not an ML-KEM public key: " + key.getClass().getSimpleName());
        }
        return new PqcPublicKey((MLKEMPublicKeyParameters) key);
    }

    /** Parses every "PRIVATE KEY" block in the text; at least one is required. */
    public static List<PqcPrivateKey> parsePrivateKeysPem(String pem) {
        List<byte[]> blocks = Pem.decodeAll(pem, "PRIVATE KEY");
        if (blocks.isEmpty()) {
            throw new PqcException("no PRIVATE KEY PEM block found");
        }
        List<PqcPrivateKey> keys = new ArrayList<>(blocks.size());
        for (byte[] der : blocks) {
            keys.add(decodePrivateKey(der));
        }
        return keys;
    }

    public static PqcPrivateKey decodePrivateKey(byte[] pkcs8) {
        AsymmetricKeyParameter key;
        try {
            key = PrivateKeyFactory.createKey(pkcs8);
        } catch (IOException | RuntimeException e) {
            throw new PqcException("could not decode private key: " + e.getMessage(), e);
        }
        if (!(key instanceof MLKEMPrivateKeyParameters)) {
            throw new PqcException("not an ML-KEM private key: " + key.getClass().getSimpleName());
        }
        return new PqcPrivateKey((MLKEMPrivateKeyParameters) key);
    }

    public static PqcPublicKey readPublicKey(Path file) throws IOException {
        return parsePublicKeyPem(Files.readString(file, StandardCharsets.US_ASCII));
    }

    public static List<PqcPrivateKey> readPrivateKeys(Path file) throws IOException {
        return parsePrivateKeysPem(Files.readString(file, StandardCharsets.US_ASCII));
    }

    // ---- writing -------------------------------------------------------------------------------

    /**
     * Writes the key pair as PEM files. The private key file is created readable only by its owner
     * (POSIX permissions, or an owner-only ACL on Windows, best effort).
     */
    public static void writeKeyPair(PqcKeyPair pair, Path publicKeyFile, Path privateKeyFile, boolean overwrite)
            throws IOException {
        if (!overwrite) {
            for (Path p : List.of(publicKeyFile, privateKeyFile)) {
                if (Files.exists(p)) {
                    throw new FileAlreadyExistsException(p.toString());
                }
            }
        }
        writePrivate(privateKeyFile, pair.privateKey().toPem());
        Files.writeString(publicKeyFile, pair.publicKey().toPem(), StandardCharsets.US_ASCII);
    }

    private static void writePrivate(Path file, String pem) throws IOException {
        Files.deleteIfExists(file);
        Set<String> views = file.getFileSystem().supportedFileAttributeViews();
        if (views.contains("posix")) {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.writeString(file, pem, StandardCharsets.US_ASCII);
            return;
        }
        Files.writeString(file, pem, StandardCharsets.US_ASCII);
        if (views.contains("acl")) {
            try {
                AclFileAttributeView acl = Files.getFileAttributeView(file, AclFileAttributeView.class);
                UserPrincipal owner = Files.getOwner(file);
                AclEntry ownerOnly = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                        .build();
                acl.setAcl(List.of(ownerOnly));
            } catch (IOException | UnsupportedOperationException | SecurityException ignored) {
                // Best effort: leave default permissions in place.
            }
        }
    }

    // ---- encodings -----------------------------------------------------------------------------

    static byte[] encodeSpki(MLKEMPublicKeyParameters key) {
        try {
            return SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(key).getEncoded();
        } catch (IOException e) {
            throw new PqcException("could not encode public key", e);
        }
    }

    static byte[] encodePkcs8(MLKEMPrivateKeyParameters key) {
        try {
            return PrivateKeyInfoFactory.createPrivateKeyInfo(key).getEncoded();
        } catch (IOException e) {
            throw new PqcException("could not encode private key", e);
        }
    }
}
