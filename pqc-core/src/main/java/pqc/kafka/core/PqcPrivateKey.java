package pqc.kafka.core;

import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;

/** An ML-KEM private (decapsulation) key. */
public final class PqcPrivateKey {
    private final KemAlgorithm algorithm;
    private final MLKEMPrivateKeyParameters parameters;
    private final PqcPublicKey publicKey;

    PqcPrivateKey(MLKEMPrivateKeyParameters parameters) {
        this.parameters = parameters;
        this.algorithm = KemAlgorithm.fromParameters(parameters.getParameters());
        this.publicKey = new PqcPublicKey(parameters.getPublicKeyParameters());
    }

    public KemAlgorithm algorithm() {
        return algorithm;
    }

    public PqcPublicKey publicKey() {
        return publicKey;
    }

    public String keyIdHex() {
        return publicKey.keyIdHex();
    }

    /** PKCS#8 PEM. Handle the result as a secret. */
    public String toPem() {
        return Pem.encode("PRIVATE KEY", PqcKeys.encodePkcs8(parameters));
    }

    MLKEMPrivateKeyParameters parameters() {
        return parameters;
    }

    @Override
    public String toString() {
        return algorithm + " private key " + keyIdHex();
    }
}
