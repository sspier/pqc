# pqc

Post-quantum encryption for Kafka payloads. One envelope format, three ways to use it:

| Component | What it is | Artifact |
|---|---|---|
| **CLI** | `pqc keygen / encrypt / decrypt / inspect` | `pqc-cli/target/pqc.jar` |
| **HTTP API** | `pqc serve`: encrypt (and optionally decrypt) payloads over HTTP | same jar |
| **Kafka Connect SMT** | `PqcEncrypt` / `PqcDecrypt` transforms that encrypt every record passing through a connector | `pqc-connect/target/pqc-connect-<version>.jar` |
| **Java library** | `PqcEncryptor` / `PqcDecryptor` in `pqc-core` | `pqc-core` |

## Cryptography

Hybrid public-key encryption (KEM/DEM), per message:

1. **ML-KEM** (NIST FIPS 203, default ML-KEM-768) encapsulates a fresh 32-byte shared secret to the recipient's public key.
2. **HKDF-SHA256** derives an AES-256 key from that secret.
3. **AES-256-GCM** encrypts the payload, with the entire envelope header as associated data.

Every message gets its own key, and any change to any byte of the envelope causes decryption to fail.
Implementation: Bouncy Castle (`bcprov-jdk18on`) low-level API for ML-KEM/HKDF, and the JDK for AES-GCM.

### Envelope format (v1)

```
offset  len     field
0       3       magic "PQC"
3       1       version = 1
4       1       KEM id: 1 = ML-KEM-512, 2 = ML-KEM-768, 3 = ML-KEM-1024
5       1       content type: 0 bytes, 1 UTF-8 string, 2 Connect JSON (schema + payload)
6       8       key id = SHA-256(SubjectPublicKeyInfo)[0..8]
14      12      AES-GCM nonce
26      n       ML-KEM ciphertext (768 / 1088 / 1568 bytes)
26+n    m+16    AES-256-GCM ciphertext + tag
```

**Size overhead per message:** 1,130 bytes with ML-KEM-768 (810 with ML-KEM-512, 1,610 with ML-KEM-1024).
For small records this is significant, so check `max.message.bytes` and size your storage accordingly.

The key id lets a decryptor that holds several private keys pick the right one, which makes
**key rotation** simple: publish a new public key to the encryptors, and keep both old and new
private keys on the decryptors until old data ages out.

Keys are standard PEM: `PUBLIC KEY` (SubjectPublicKeyInfo) and `PRIVATE KEY` (PKCS#8), using the
NIST ML-KEM OIDs.

## Build

Requires JDK 17+. The Maven wrapper downloads Maven itself.

```bash
./mvnw verify       # build and run all tests  (Windows: mvnw.cmd verify)
./mvnw verify -DskipITs                                   # unit tests only
./mvnw verify -pl pqc-connect -am -Dpqc.it.kafkaImage=apache/kafka:4.1.0   # integration test on another Kafka version
```

`verify` also runs `PqcConnectIT`, an integration test that uses Testcontainers and needs Docker.
It starts a real Kafka broker and a Kafka Connect worker (distributed mode), installs the shaded
plugin jar, and creates connectors through the REST API. It then checks that:
- the worker finds all four transforms with the right version;
- encrypted topics contain only envelopes;
- the sinks receive the original strings and Structs;
- a sink with the wrong key sends every record to its DLQ.

Without Docker the test is skipped locally, but it fails when `CI` is set.

## CLI

```bash
alias pqc='java -jar pqc-cli/target/pqc.jar'

# Generate keys: keys/orders.pub.pem (share it) and keys/orders.key.pem (secret)
pqc keygen -o keys/orders                       # ML-KEM-768
pqc keygen -o keys/orders -a ML-KEM-1024        # stronger parameter set

# Files or stdin/stdout ("-" is the default for -i/-o)
pqc encrypt -p keys/orders.pub.pem -i report.json -o report.json.pqc
pqc decrypt -k keys/orders.key.pem -i report.json.pqc
pqc inspect -i report.json.pqc                  # header only, no key needed

# Base64 text instead of binary
pqc encrypt -p keys/orders.pub.pem --base64 < msg.txt > msg.b64
pqc decrypt -k keys/orders.key.pem --base64 < msg.b64

# Line mode: one envelope per input line, base64, one per output line, for Kafka console tools
cat events.jsonl | pqc encrypt -p keys/orders.pub.pem --lines \
  | kafka-console-producer.sh --bootstrap-server localhost:9092 --topic orders-enc

kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic orders-enc --from-beginning \
  | pqc decrypt -k keys/orders.key.pem --lines

# Key rotation: pass every private key that may be needed
pqc decrypt -k keys/orders-2026.key.pem -k keys/orders-2027.key.pem -i data.pqc
```

Set `PQC_DEBUG=1` to print stack traces on errors.

## HTTP API

```bash
export PQC_API_TOKEN="$(openssl rand -hex 32)"

# Encrypt only (decrypt endpoint disabled)
pqc serve -p keys/orders.pub.pem --port 8080

# Also enable decryption
pqc serve -p keys/orders.pub.pem -k keys/orders.key.pem --port 8080
```

| Method & path | Request | Response |
|---|---|---|
| `GET /health` | (no auth) | `{"status":"ok"}` |
| `GET /v1/key` | | `{"keyId","algorithm","publicKeyPem","decryptEnabled"}` |
| `POST /v1/encrypt` | raw bytes | raw envelope (`application/octet-stream`) |
| `POST /v1/encrypt` | JSON `{"text":"..."}` or `{"data":"<base64>"}` | `{"keyId","algorithm","ciphertext":"<base64>"}` |
| `POST /v1/decrypt` | raw envelope | raw plaintext |
| `POST /v1/decrypt` | JSON `{"ciphertext":"<base64>"}` | `{"keyId","contentType","text"}` or `{..., "data":"<base64>"}` |

JSON mode is chosen by `Content-Type: application/json`. Errors are `{"error": "..."}` with a 4xx/5xx status.

```bash
curl -s -H "Authorization: Bearer $PQC_API_TOKEN" -H 'Content-Type: application/json' \
     -d '{"text":"card ending 4242"}' http://127.0.0.1:8080/v1/encrypt

curl -s -H "Authorization: Bearer $PQC_API_TOKEN" --data-binary @payload.bin \
     http://127.0.0.1:8080/v1/encrypt > payload.pqc
```

Security defaults:
- Binds to `127.0.0.1` by default.
- The bearer token comes from an environment variable (default `PQC_API_TOKEN`; change it with
  `--token-env`), never from a command line argument.
- A token is **required** when binding to a non-loopback address or when decryption is enabled,
  unless you pass `--allow-unauthenticated`.
- The server speaks plain HTTP. For anything beyond localhost, put it behind a TLS-terminating
  proxy, ideally one that negotiates a hybrid PQC key exchange such as X25519MLKEM768.
- Request bodies are capped at 10 MiB (`--max-body-bytes`), and payloads are never logged.

## Kafka Connect SMT

Copy `pqc-connect/target/pqc-connect-<version>.jar` into a directory on the worker's `plugin.path`
(for example `/opt/connect-plugins/pqc/`) on **every** worker, then restart the workers.

Transforms:

| Class | Effect |
|---|---|
| `pqc.kafka.connect.PqcEncrypt$Value` | encrypt the record value |
| `pqc.kafka.connect.PqcEncrypt$Key` | encrypt the record key (see caveat below) |
| `pqc.kafka.connect.PqcDecrypt$Value` | decrypt the record value and restore its original type and schema |
| `pqc.kafka.connect.PqcDecrypt$Key` | decrypt the record key |

The encrypted side must use **`org.apache.kafka.connect.converters.ByteArrayConverter`**, because
the transform outputs envelope bytes.

How values are handled: `byte[]` and `String` values are encrypted as they are. Structured values
(Struct, Map, List and others) are serialized with JsonConverter, schema included, so `PqcDecrypt`
restores the original value **and schema**. A sink connector can then use Avro, JSON Schema or
Protobuf as normal. Tombstones (null values) pass through unchanged.

### Source connector: encrypt before data reaches Kafka

```json
{
  "name": "orders-source",
  "config": {
    "connector.class": "io.debezium.connector.postgresql.PostgresConnector",
    "value.converter": "org.apache.kafka.connect.converters.ByteArrayConverter",
    "transforms": "encrypt",
    "transforms.encrypt.type": "pqc.kafka.connect.PqcEncrypt$Value",
    "transforms.encrypt.public.key.path": "/etc/pqc/orders.pub.pem"
  }
}
```

### Sink connector: decrypt on the way out

```json
{
  "name": "orders-sink",
  "config": {
    "connector.class": "io.confluent.connect.jdbc.JdbcSinkConnector",
    "topics": "orders",
    "value.converter": "org.apache.kafka.connect.converters.ByteArrayConverter",
    "transforms": "decrypt",
    "transforms.decrypt.type": "pqc.kafka.connect.PqcDecrypt$Value",
    "transforms.decrypt.private.key.pem": "${file:/etc/pqc/secrets.properties:orders.private.key}",
    "errors.tolerance": "all",
    "errors.deadletterqueue.topic.name": "orders-dlq"
  }
}
```

| Option | Transform | Description |
|---|---|---|
| `public.key.path` | Encrypt | PEM file on each worker. Set either this or `public.key.pem`. |
| `public.key.pem` | Encrypt | Inline PEM. |
| `private.key.paths` | Decrypt | Comma-separated PEM files. Multiple keys are allowed, for rotation. |
| `private.key.pem` | Decrypt | Inline PEM, one or more blocks. A `PASSWORD` type, so it is masked in worker logs. Supply it through a ConfigProvider so the raw key never appears in the connector config. |
| `on.unencrypted` | Decrypt | `fail` (default) or `passthrough` for records that are not envelopes. |

The SMT works the same way in MirrorMaker 2: encrypt when replicating out of a trusted cluster and
decrypt when replicating in. Decryption failures (wrong key, tampering) raise a `DataException`, so
Connect's `errors.tolerance` and DLQ settings apply.

**Encrypting keys:** encryption is randomized, so the same key encrypts differently every time.
That breaks key-based partitioning, ordering per key, and log compaction. Encrypt keys only if you
accept those effects.

## Using the library directly

```java
PqcKeyPair kp = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
byte[] envelope = new PqcEncryptor(kp.publicKey()).encrypt(payload);
byte[] plain = new PqcDecryptor(List.of(kp.privateKey())).decrypt(envelope).plaintext();
```

You can use `PqcEncryptor` directly in a producer `Serializer`, or wrap another serializer with it.

## Security notes and limitations

- **Confidentiality and integrity, not authenticity of the sender.** Anyone with the public key can
  create valid envelopes. If consumers must know who produced a message, add signatures, for example
  ML-DSA (FIPS 204). That is a natural next feature.
- Private keys are stored as unencrypted PKCS#8. `keygen` restricts file permissions (`0600`, or an
  owner-only ACL on Windows). In production, keep them in a secret manager and inject them through a
  Connect ConfigProvider.
- Bouncy Castle `bcprov` is not the FIPS-certified `bc-fips` module. If you need FIPS 140-3
  validation, swap in a validated provider.
- Not yet independently reviewed. Treat this as pre-1.0 software.

## License

Apache 2.0. See [LICENSE](LICENSE).
