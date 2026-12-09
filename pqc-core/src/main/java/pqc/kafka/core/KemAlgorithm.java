package pqc.kafka.core;

import java.util.Locale;

import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;

/** The FIPS 203 ML-KEM parameter sets. The id is the byte written into the envelope header. */
public enum KemAlgorithm {
    ML_KEM_512(1, "ML-KEM-512", MLKEMParameters.ml_kem_512, 768),
    ML_KEM_768(2, "ML-KEM-768", MLKEMParameters.ml_kem_768, 1088),
    ML_KEM_1024(3, "ML-KEM-1024", MLKEMParameters.ml_kem_1024, 1568);

    private final byte id;
    private final String displayName;
    private final MLKEMParameters parameters;
    private final int ciphertextLength;

    KemAlgorithm(int id, String displayName, MLKEMParameters parameters, int ciphertextLength) {
        this.id = (byte) id;
        this.displayName = displayName;
        this.parameters = parameters;
        this.ciphertextLength = ciphertextLength;
    }

    public byte id() {
        return id;
    }

    public String displayName() {
        return displayName;
    }

    /** Length in bytes of the ML-KEM ciphertext (encapsulated key) for this parameter set. */
    public int ciphertextLength() {
        return ciphertextLength;
    }

    MLKEMParameters parameters() {
        return parameters;
    }

    public static KemAlgorithm fromId(byte id) {
        for (KemAlgorithm a : values()) {
            if (a.id == id) {
                return a;
            }
        }
        throw new PqcException("unsupported KEM algorithm id " + (id & 0xff));
    }

    /** Accepts "ML-KEM-768", "ml_kem_768", "MLKEM768" and so on. */
    public static KemAlgorithm fromName(String name) {
        String wanted = normalize(name);
        for (KemAlgorithm a : values()) {
            if (normalize(a.displayName).equals(wanted)) {
                return a;
            }
        }
        throw new IllegalArgumentException(
                "unknown algorithm '" + name + "'; expected ML-KEM-512, ML-KEM-768 or ML-KEM-1024");
    }

    static KemAlgorithm fromParameters(MLKEMParameters p) {
        for (KemAlgorithm a : values()) {
            if (a.parameters == p || a.parameters.getName().equalsIgnoreCase(p.getName())) {
                return a;
            }
        }
        throw new PqcException("unsupported ML-KEM parameter set " + p.getName());
    }

    private static String normalize(String s) {
        return s.trim().toUpperCase(Locale.ROOT).replace("-", "").replace("_", "");
    }

    @Override
    public String toString() {
        return displayName;
    }
}
