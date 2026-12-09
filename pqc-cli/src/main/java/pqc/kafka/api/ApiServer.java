package pqc.kafka.api;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import pqc.kafka.core.ContentType;
import pqc.kafka.core.DecryptedPayload;
import pqc.kafka.core.PqcDecryptor;
import pqc.kafka.core.PqcEncryptor;
import pqc.kafka.core.PqcException;
import pqc.kafka.core.PqcPublicKey;

/**
 * HTTP API on the JDK's built-in server.
 *
 * <pre>
 * GET  /health        liveness, no auth
 * GET  /v1/key        the encryption key's id, algorithm and PEM
 * POST /v1/encrypt    raw body -&gt; raw envelope, or JSON {"data": b64} / {"text": "..."} -&gt; {"ciphertext": b64, ...}
 * POST /v1/decrypt    raw envelope -&gt; raw plaintext, or JSON {"ciphertext": b64} -&gt; {"data": b64} / {"text": "..."}
 * </pre>
 *
 * Requests with {@code Content-Type: application/json} use the JSON forms; anything else is treated
 * as raw bytes. Payloads are never logged.
 */
public final class ApiServer implements AutoCloseable {
    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpServer server;
    private final ExecutorService executor;
    private final PqcPublicKey publicKey;
    private final PqcEncryptor encryptor;
    private final PqcDecryptor decryptor;
    private final byte[] token;
    private final int maxBodyBytes;

    /**
     * @param decryptor may be null, which disables /v1/decrypt
     * @param token     bearer token required on /v1/*; null disables authentication
     */
    public ApiServer(InetSocketAddress address, PqcPublicKey publicKey, PqcDecryptor decryptor, String token,
                     int maxBodyBytes) throws IOException {
        this.publicKey = publicKey;
        this.encryptor = new PqcEncryptor(publicKey);
        this.decryptor = decryptor;
        this.token = token == null ? null : token.getBytes(StandardCharsets.UTF_8);
        this.maxBodyBytes = maxBodyBytes;
        this.server = HttpServer.create(address, 0);
        this.executor = Executors.newFixedThreadPool(Math.max(4, Runtime.getRuntime().availableProcessors()));
        server.setExecutor(executor);
        server.createContext("/", this::handle);
    }

    public void start() {
        server.start();
    }

    public InetSocketAddress address() {
        return server.getAddress();
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
    }

    private void handle(HttpExchange ex) throws IOException {
        try {
            String path = ex.getRequestURI().getPath();
            if (path.equals("/health")) {
                requireMethod(ex, "GET");
                sendJson(ex, 200, JSON.createObjectNode().put("status", "ok"));
                return;
            }
            if (!authorized(ex)) {
                ex.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                throw new ApiError(401, "missing or invalid bearer token");
            }
            switch (path) {
                case "/v1/key" -> keyInfo(ex);
                case "/v1/encrypt" -> encrypt(ex);
                case "/v1/decrypt" -> decrypt(ex);
                default -> throw new ApiError(404, "not found");
            }
        } catch (ApiError e) {
            sendError(ex, e.status(), e.getMessage());
        } catch (PqcException | IllegalArgumentException e) {
            sendError(ex, 400, e.getMessage());
        } catch (Exception e) {
            System.err.println("pqc API internal error: " + e);
            sendError(ex, 500, "internal error");
        } finally {
            ex.close();
        }
    }

    private void keyInfo(HttpExchange ex) throws IOException {
        requireMethod(ex, "GET");
        ObjectNode body = JSON.createObjectNode()
                .put("keyId", publicKey.keyIdHex())
                .put("algorithm", publicKey.algorithm().displayName())
                .put("publicKeyPem", publicKey.toPem())
                .put("decryptEnabled", decryptor != null);
        sendJson(ex, 200, body);
    }

    private void encrypt(HttpExchange ex) throws IOException {
        requireMethod(ex, "POST");
        byte[] body = readBody(ex);
        if (!isJson(ex)) {
            sendBytes(ex, 200, "application/octet-stream", encryptor.encrypt(body));
            return;
        }
        JsonNode req = parseJson(body);
        byte[] envelope;
        if (req.hasNonNull("text")) {
            envelope = encryptor.encryptString(req.get("text").asText());
        } else if (req.hasNonNull("data")) {
            envelope = encryptor.encrypt(decodeBase64(req.get("data").asText(), "data"));
        } else {
            throw new ApiError(400, "JSON body must contain \"data\" (base64) or \"text\"");
        }
        ObjectNode resp = JSON.createObjectNode()
                .put("keyId", publicKey.keyIdHex())
                .put("algorithm", publicKey.algorithm().displayName())
                .put("ciphertext", Base64.getEncoder().encodeToString(envelope));
        sendJson(ex, 200, resp);
    }

    private void decrypt(HttpExchange ex) throws IOException {
        if (decryptor == null) {
            throw new ApiError(404, "decryption is not enabled on this server");
        }
        requireMethod(ex, "POST");
        byte[] body = readBody(ex);
        if (!isJson(ex)) {
            sendBytes(ex, 200, "application/octet-stream", decryptor.decrypt(body).plaintext());
            return;
        }
        JsonNode req = parseJson(body);
        if (!req.hasNonNull("ciphertext")) {
            throw new ApiError(400, "JSON body must contain \"ciphertext\" (base64)");
        }
        DecryptedPayload p = decryptor.decrypt(decodeBase64(req.get("ciphertext").asText(), "ciphertext"));
        ObjectNode resp = JSON.createObjectNode()
                .put("keyId", p.keyIdHex())
                .put("contentType", ContentType.name(p.contentType()));
        if (p.contentType() == ContentType.UTF8_STRING) {
            resp.put("text", p.plaintextAsString());
        } else {
            resp.put("data", Base64.getEncoder().encodeToString(p.plaintext()));
        }
        sendJson(ex, 200, resp);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private boolean authorized(HttpExchange ex) {
        if (token == null) {
            return true;
        }
        String header = ex.getRequestHeaders().getFirst("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return false;
        }
        byte[] presented = header.substring(7).trim().getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(presented, token);
    }

    private static void requireMethod(HttpExchange ex, String method) {
        if (!ex.getRequestMethod().equalsIgnoreCase(method)) {
            ex.getResponseHeaders().set("Allow", method);
            throw new ApiError(405, "method not allowed; use " + method);
        }
    }

    private static boolean isJson(HttpExchange ex) {
        String ct = ex.getRequestHeaders().getFirst("Content-Type");
        return ct != null && ct.toLowerCase(java.util.Locale.ROOT).startsWith("application/json");
    }

    private byte[] readBody(HttpExchange ex) throws IOException {
        int limit = maxBodyBytes == Integer.MAX_VALUE ? maxBodyBytes : maxBodyBytes + 1;
        byte[] body;
        try (InputStream in = ex.getRequestBody()) {
            body = in.readNBytes(limit);
        }
        if (body.length > maxBodyBytes) {
            throw new ApiError(413, "request body exceeds " + maxBodyBytes + " bytes");
        }
        return body;
    }

    private static JsonNode parseJson(byte[] body) {
        try {
            JsonNode node = JSON.readTree(body);
            if (node == null || !node.isObject()) {
                throw new ApiError(400, "request body must be a JSON object");
            }
            return node;
        } catch (JsonProcessingException e) {
            throw new ApiError(400, "invalid JSON: " + e.getOriginalMessage());
        } catch (IOException e) {
            throw new ApiError(400, "invalid JSON");
        }
    }

    private static byte[] decodeBase64(String value, String field) {
        try {
            return Base64.getMimeDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new ApiError(400, "\"" + field + "\" is not valid base64");
        }
    }

    private static void sendJson(HttpExchange ex, int status, JsonNode body) throws IOException {
        sendBytes(ex, status, "application/json", JSON.writeValueAsBytes(body));
    }

    private static void sendError(HttpExchange ex, int status, String message) throws IOException {
        sendJson(ex, status, JSON.createObjectNode().put("error", message == null ? "error" : message));
    }

    private static void sendBytes(HttpExchange ex, int status, String contentType, byte[] body) throws IOException {
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-store");
        ex.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        if (body.length > 0) {
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        }
    }
}
