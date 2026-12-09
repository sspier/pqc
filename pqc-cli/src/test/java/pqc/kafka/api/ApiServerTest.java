package pqc.kafka.api;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import pqc.kafka.core.Envelope;
import pqc.kafka.core.KemAlgorithm;
import pqc.kafka.core.PqcDecryptor;
import pqc.kafka.core.PqcKeyPair;
import pqc.kafka.core.PqcKeys;

class ApiServerTest {
    private static final String TOKEN = "test-token";
    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpClient http = HttpClient.newHttpClient();
    private PqcKeyPair keys;
    private ApiServer server;
    private String base;

    @BeforeEach
    void start() throws Exception {
        keys = PqcKeys.generate(KemAlgorithm.ML_KEM_768);
        server = new ApiServer(new InetSocketAddress("127.0.0.1", 0), keys.publicKey(),
                new PqcDecryptor(List.of(keys.privateKey())), TOKEN, 4096);
        server.start();
        base = "http://127.0.0.1:" + server.address().getPort();
    }

    @AfterEach
    void stop() {
        server.close();
    }

    private HttpRequest.Builder req(String path) {
        return HttpRequest.newBuilder(URI.create(base + path)).header("Authorization", "Bearer " + TOKEN);
    }

    @Test
    void rawEncryptThenDecrypt() throws Exception {
        byte[] plaintext = "raw payload".getBytes(StandardCharsets.UTF_8);
        HttpResponse<byte[]> enc = http.send(req("/v1/encrypt")
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(plaintext)).build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, enc.statusCode());
        assertTrue(Envelope.isEnvelope(enc.body()));

        HttpResponse<byte[]> dec = http.send(req("/v1/decrypt")
                .POST(HttpRequest.BodyPublishers.ofByteArray(enc.body())).build(), HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, dec.statusCode());
        assertArrayEquals(plaintext, dec.body());
    }

    @Test
    void jsonTextRoundTrip() throws Exception {
        HttpResponse<String> enc = http.send(req("/v1/encrypt")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"text\":\"hello json\"}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, enc.statusCode());
        JsonNode encBody = JSON.readTree(enc.body());
        assertEquals(keys.publicKey().keyIdHex(), encBody.get("keyId").asText());

        String ct = encBody.get("ciphertext").asText();
        HttpResponse<String> dec = http.send(req("/v1/decrypt")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{\"ciphertext\":\"" + ct + "\"}")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, dec.statusCode());
        assertEquals("hello json", JSON.readTree(dec.body()).get("text").asText());
    }

    @Test
    void jsonBinaryData() throws Exception {
        byte[] data = {0, 1, 2, (byte) 0xff};
        String body = "{\"data\":\"" + Base64.getEncoder().encodeToString(data) + "\"}";
        HttpResponse<String> enc = http.send(req("/v1/encrypt").header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        byte[] envelope = Base64.getDecoder().decode(JSON.readTree(enc.body()).get("ciphertext").asText());
        assertArrayEquals(data, new PqcDecryptor(List.of(keys.privateKey())).decrypt(envelope).plaintext());
    }

    @Test
    void rejectsMissingOrWrongToken() throws Exception {
        HttpResponse<String> none = http.send(HttpRequest.newBuilder(URI.create(base + "/v1/key")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(401, none.statusCode());

        HttpResponse<String> wrong = http.send(HttpRequest.newBuilder(URI.create(base + "/v1/key"))
                .header("Authorization", "Bearer nope").GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(401, wrong.statusCode());

        HttpResponse<String> health = http.send(HttpRequest.newBuilder(URI.create(base + "/health")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertEquals(200, health.statusCode());
    }

    @Test
    void errorsAreClientErrors() throws Exception {
        HttpResponse<String> notEnvelope = http.send(req("/v1/decrypt")
                .POST(HttpRequest.BodyPublishers.ofString("not an envelope")).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(400, notEnvelope.statusCode());

        HttpResponse<String> tooBig = http.send(req("/v1/encrypt")
                .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[8192])).build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(413, tooBig.statusCode());

        HttpResponse<String> wrongMethod = http.send(req("/v1/encrypt").GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(405, wrongMethod.statusCode());

        HttpResponse<String> unknown = http.send(req("/v1/nope").GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(404, unknown.statusCode());
    }
}
