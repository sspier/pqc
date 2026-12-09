package pqc.kafka.connect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.serialization.ByteArrayDeserializer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.kafka.KafkaContainer;
import org.testcontainers.utility.MountableFile;

import pqc.kafka.core.ContentType;
import pqc.kafka.core.DecryptedPayload;
import pqc.kafka.core.Envelope;
import pqc.kafka.core.KemAlgorithm;
import pqc.kafka.core.PqcDecryptor;
import pqc.kafka.core.PqcKeyPair;
import pqc.kafka.core.PqcKeys;

/**
 * Runs the shaded plugin jar in a real Kafka Connect worker (distributed mode) against a real
 * broker, both in Docker. Connectors are created through the Connect REST API with the same kind
 * of JSON a user would send.
 *
 * <pre>
 * input file ─► FileStreamSource ─► [HoistField] ─► PqcEncrypt ─► topic ─► PqcDecrypt ─► FileStreamSink
 * </pre>
 *
 * Skipped locally when Docker is unavailable; fails in CI (CI=true) instead of skipping.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PqcConnectIT {
    private static final String KAFKA_IMAGE = System.getProperty("pqc.it.kafkaImage", "apache/kafka:3.9.1");
    private static final String EXPECTED_VERSION = System.getProperty("pqc.expected.version");
    private static final Duration TIMEOUT = Duration.ofSeconds(90);

    private static final List<String> LINES = List.of(
            "order 1001: 3 x widget",
            "héllo wörld — ünïcode ✓ 日本語",
            "json-ish {\"card\":\"4242\",\"note\":\"quote \\\" and comma,\"}");

    private final HttpClient http = HttpClient.newHttpClient();
    private Network network;
    private KafkaContainer kafka;
    private GenericContainer<?> connect;
    private PqcKeyPair goodKey;
    private PqcKeyPair wrongKey;
    private String connectUrl;

    @BeforeAll
    void startCluster() throws Exception {
        boolean docker = DockerClientFactory.instance().isDockerAvailable();
        if (!docker && System.getenv("CI") != null) {
            fail("Docker is required for the Connect integration test in CI");
        }
        Assumptions.assumeTrue(docker, "Docker is not available; skipping Kafka Connect integration test");

        Path pluginJar = Path.of(System.getProperty("pqc.connect.jar", "target/missing.jar"));
        assertTrue(Files.isRegularFile(pluginJar), "plugin jar not found at " + pluginJar + " (run via mvn verify)");

        goodKey = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        wrongKey = PqcKeys.generate(KemAlgorithm.ML_KEM_768);

        System.out.println("[it] docker host address: " + DockerClientFactory.instance().dockerHostIpAddress());
        network = Network.newNetwork();
        // KafkaContainer advertises BROKER://<container hostname>:9093 for in-network clients;
        // pinning the hostname to the network alias makes that kafka:9093 for the Connect worker.
        kafka = new KafkaContainer(KAFKA_IMAGE)
                .withNetwork(network)
                .withNetworkAliases("kafka")
                .withCreateContainerCmdModifier(cmd -> cmd.withHostName("kafka"))
                .withLogConsumer(frame -> System.out.print("[kafka] " + frame.getUtf8String()));
        kafka.start();
        System.out.println("[it] kafka bootstrap for host clients: " + kafka.getBootstrapServers());

        String worker = String.join("\n",
                "bootstrap.servers=kafka:9093",
                "group.id=pqc-it",
                "config.storage.topic=_connect-configs",
                "offset.storage.topic=_connect-offsets",
                "status.storage.topic=_connect-status",
                "config.storage.replication.factor=1",
                "offset.storage.replication.factor=1",
                "status.storage.replication.factor=1",
                "key.converter=org.apache.kafka.connect.storage.StringConverter",
                "value.converter=org.apache.kafka.connect.storage.StringConverter",
                "offset.flush.interval.ms=1000",
                "listeners=http://0.0.0.0:8083",
                "rest.advertised.host.name=connect",
                // /tmp/plugins/file gets Kafka's own FileStream connectors (see the command below).
                "plugin.path=/opt/plugins,/tmp/plugins",
                // Only plugins with a ServiceLoader manifest are found: proves ours is correct.
                "plugin.discovery=service_load",
                "");

        connect = new GenericContainer<>(KAFKA_IMAGE)
                .withNetwork(network)
                .withNetworkAliases("connect")
                .dependsOn(kafka)
                .withEnv("LOG_DIR", "/tmp/connect-logs")
                .withEnv("KAFKA_HEAP_OPTS", "-Xmx512m")
                .withCopyToContainer(MountableFile.forHostPath(pluginJar), "/opt/plugins/pqc/pqc-connect.jar")
                .withCopyToContainer(Transferable.of(worker), "/tmp/worker.properties")
                .withCopyToContainer(Transferable.of(goodKey.publicKey().toPem()), "/opt/keys/good.pub.pem")
                .withCopyToContainer(Transferable.of(goodKey.privateKey().toPem()), "/opt/keys/good.key.pem")
                .withCopyToContainer(Transferable.of(wrongKey.privateKey().toPem()), "/opt/keys/wrong.key.pem")
                .withCopyToContainer(Transferable.of(String.join("\n", LINES) + "\n"), "/tmp/input.txt")
                // kafka-run-class.sh deliberately leaves connect-file-*.jar off the classpath, so install
                // the FileStream connectors as a plugin before starting the worker.
                .withCommand("sh", "-c", "mkdir -p /tmp/plugins/file"
                        + " && cp /opt/kafka/libs/connect-file-*.jar /tmp/plugins/file/"
                        + " && exec /opt/kafka/bin/connect-distributed.sh /tmp/worker.properties")
                .withLogConsumer(frame -> System.out.print("[connect] " + frame.getUtf8String()))
                .withExposedPorts(8083)
                .waitingFor(Wait.forHttp("/connectors").forPort(8083).forStatusCode(200)
                        .withStartupTimeout(Duration.ofMinutes(3)));
        connect.start();
        connectUrl = "http://" + connect.getHost() + ":" + connect.getMappedPort(8083);
    }

    @AfterAll
    void stopCluster() {
        if (connect != null) {
            connect.stop();
        }
        if (kafka != null) {
            kafka.stop();
        }
        if (network != null) {
            network.close();
        }
    }

    @Test
    void workerDiscoversAllTransformsWithVersion() throws Exception {
        String plugins = get("/connector-plugins?connectorsOnly=false");
        for (String cls : List.of("PqcEncrypt$Key", "PqcEncrypt$Value", "PqcDecrypt$Key", "PqcDecrypt$Value")) {
            String expected = "\"class\":\"pqc.kafka.connect." + cls + "\",\"type\":\"transformation\",\"version\":\""
                    + EXPECTED_VERSION + "\"";
            assertTrue(plugins.contains(expected), "worker did not report " + expected + "\nplugins: " + plugins);
        }
    }

    @Test
    void encryptsInSourceAndDecryptsInSink() throws Exception {
        Map<String, String> encrypt = Map.of(
                "transforms.encrypt.type", "pqc.kafka.connect.PqcEncrypt$Value",
                "transforms.encrypt.public.key.path", "/opt/keys/good.pub.pem");

        // String values
        createConnector("src-string", merge(fileSource("enc-string"), Map.of("transforms", "encrypt"), encrypt));
        createConnector("sink-string", fileSink("enc-string", "/tmp/sink-string.txt", "good"));

        // Struct values with a schema (HoistField wraps each line as Struct{line})
        createConnector("src-struct", merge(fileSource("enc-struct"), encrypt, Map.of(
                "transforms", "hoist,encrypt",
                "transforms.hoist.type", "org.apache.kafka.connect.transforms.HoistField$Value",
                "transforms.hoist.field", "line")));
        createConnector("sink-struct", fileSink("enc-struct", "/tmp/sink-struct.txt", "good"));

        // Wrong key: every record must go to the DLQ and nothing to the file
        createConnector("sink-wrongkey", merge(fileSink("enc-string", "/tmp/sink-wrongkey.txt", "wrong"), Map.of(
                "errors.tolerance", "all",
                "errors.deadletterqueue.topic.name", "dlq-wrongkey",
                "errors.deadletterqueue.topic.replication.factor", "1",
                "errors.deadletterqueue.context.headers.enable", "true")));

        // 1. Sinks receive the decrypted data, with the original type and schema restored.
        assertEquals(LINES, awaitLines("/tmp/sink-string.txt", LINES.size()));
        List<String> expectedStructs = LINES.stream().map(l -> "Struct{line=" + l + "}").collect(Collectors.toList());
        assertEquals(expectedStructs, awaitLines("/tmp/sink-struct.txt", LINES.size()));

        // 2. What is stored in Kafka is ciphertext only, decryptable with the private key.
        PqcDecryptor decryptor = new PqcDecryptor(List.of(goodKey.privateKey()));
        for (String topic : List.of("enc-string", "enc-struct")) {
            List<ConsumerRecord<byte[], byte[]>> records = consume(topic, LINES.size());
            for (int i = 0; i < records.size(); i++) {
                byte[] value = records.get(i).value();
                assertTrue(Envelope.isEnvelope(value), topic + " record " + i + " is not an envelope");
                String raw = new String(value, StandardCharsets.ISO_8859_1);
                assertFalse(raw.contains("widget") || raw.contains("4242"), topic + " leaks plaintext");

                DecryptedPayload p = decryptor.decrypt(value);
                if (topic.equals("enc-string")) {
                    assertEquals(ContentType.UTF8_STRING, p.contentType());
                    assertEquals(LINES.get(i), p.plaintextAsString());
                } else {
                    assertEquals(ContentType.CONNECT_JSON, p.contentType());
                    assertTrue(p.plaintextAsString().contains("\"type\":\"struct\""), p.plaintextAsString());
                }
            }
        }

        // 3. Wrong key: records land in the DLQ with the PQC error, the file stays empty, the task keeps running.
        List<ConsumerRecord<byte[], byte[]>> dlq = consume("dlq-wrongkey", LINES.size());
        for (ConsumerRecord<byte[], byte[]> r : dlq) {
            assertEquals("pqc.kafka.connect.PqcDecrypt$Value", header(r, "__connect.errors.class.name"));
            assertTrue(header(r, "__connect.errors.exception.message").contains("no private key loaded for key id "
                    + goodKey.publicKey().keyIdHex()));
        }
        assertEquals("", connect.execInContainer("sh", "-c", "cat /tmp/sink-wrongkey.txt 2>/dev/null").getStdout());
        assertTrue(get("/connectors/sink-wrongkey/status").contains("\"tasks\":[{\"id\":0,\"state\":\"RUNNING\""),
                "wrong-key sink task should keep running with errors.tolerance=all");
    }

    // ---- connector configs ----------------------------------------------------------------------

    private static Map<String, String> fileSource(String topic) {
        return Map.of(
                "connector.class", "org.apache.kafka.connect.file.FileStreamSourceConnector",
                "tasks.max", "1",
                "file", "/tmp/input.txt",
                "topic", topic,
                "value.converter", "org.apache.kafka.connect.converters.ByteArrayConverter");
    }

    private static Map<String, String> fileSink(String topic, String file, String key) {
        return Map.of(
                "connector.class", "org.apache.kafka.connect.file.FileStreamSinkConnector",
                "tasks.max", "1",
                "topics", topic,
                "file", file,
                "value.converter", "org.apache.kafka.connect.converters.ByteArrayConverter",
                "transforms", "decrypt",
                "transforms.decrypt.type", "pqc.kafka.connect.PqcDecrypt$Value",
                "transforms.decrypt.private.key.paths", "/opt/keys/" + key + ".key.pem");
    }

    @SafeVarargs
    private static Map<String, String> merge(Map<String, String>... maps) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map<String, String> m : maps) {
            out.putAll(m);
        }
        return out;
    }

    // ---- helpers ---------------------------------------------------------------------------------

    private void createConnector(String name, Map<String, String> config) throws Exception {
        HttpResponse<String> resp = http.send(HttpRequest.newBuilder(URI.create(connectUrl + "/connectors/" + name + "/config"))
                .header("Content-Type", "application/json")
                .PUT(HttpRequest.BodyPublishers.ofString(toJson(config))).build(), HttpResponse.BodyHandlers.ofString());
        assertTrue(resp.statusCode() == 200 || resp.statusCode() == 201,
                "creating " + name + " failed: " + resp.statusCode() + " " + resp.body());
    }

    private String get(String path) throws Exception {
        HttpResponse<String> resp = http.send(HttpRequest.newBuilder(URI.create(connectUrl + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, resp.statusCode(), path + ": " + resp.body());
        return resp.body();
    }

    private List<String> awaitLines(String file, int count) throws Exception {
        List<String> lines = new ArrayList<>();
        await("waiting for " + count + " lines in " + file, () -> {
            try {
                String out = connect.execInContainer("sh", "-c", "cat " + file + " 2>/dev/null").getStdout();
                lines.clear();
                out.lines().forEach(lines::add);
                return lines.size() >= count;
            } catch (Exception e) {
                return false;
            }
        });
        return lines;
    }

    private List<ConsumerRecord<byte[], byte[]>> consume(String topic, int count) {
        Properties props = new Properties();
        props.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.getBootstrapServers());
        props.put(ConsumerConfig.GROUP_ID_CONFIG, "pqc-it-" + UUID.randomUUID());
        props.put(ConsumerConfig.AUTO_OFFSET_RESET_CONFIG, "earliest");
        props.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, ByteArrayDeserializer.class.getName());
        props.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, ByteArrayDeserializer.class.getName());
        List<ConsumerRecord<byte[], byte[]>> records = new ArrayList<>();
        try (KafkaConsumer<byte[], byte[]> consumer = new KafkaConsumer<>(props)) {
            consumer.subscribe(List.of(topic));
            await("waiting for " + count + " records in " + topic, () -> {
                consumer.poll(Duration.ofMillis(500)).forEach(records::add);
                return records.size() >= count;
            });
        }
        assertEquals(count, records.size(), "unexpected record count in " + topic);
        return records;
    }

    private static String header(ConsumerRecord<?, ?> r, String name) {
        Header h = r.headers().lastHeader(name);
        assertTrue(h != null, "missing header " + name);
        return new String(h.value(), StandardCharsets.UTF_8);
    }

    private void await(String what, BooleanSupplier condition) {
        long deadline = System.nanoTime() + TIMEOUT.toNanos();
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                fail("interrupted while " + what);
            }
        }
        String logs = connect.getLogs();
        fail("timed out " + what + "\n--- last Connect log lines ---\n"
                + logs.substring(Math.max(0, logs.length() - 6000)));
    }

    private static String toJson(Map<String, String> map) {
        return map.entrySet().stream()
                .map(e -> quote(e.getKey()) + ":" + quote(e.getValue()))
                .collect(Collectors.joining(",", "{", "}"));
    }

    private static String quote(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                default -> b.append(c);
            }
        }
        return b.append('"').toString();
    }
}
