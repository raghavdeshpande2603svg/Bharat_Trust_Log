package gov.bharat.trustlog;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.*;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;

public final class App {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final DataStore store;
    private final HttpServer server;

    public App() throws Exception {
        store = new DataStore("data/bharat-trust-log.db");
        server = HttpServer.create(new InetSocketAddress(Integer.getInteger("server.port", 8080)), 0);
        routes();
    }

    private void routes() {
        server.createContext("/", this::serveStatic);
        server.createContext("/api/stats", this::stats);
        server.createContext("/api/documents", this::documents);
        server.createContext("/api/document/", this::document);
        server.createContext("/api/issue", this::issue);
        server.createContext("/api/correct", this::correct);
        server.createContext("/api/revoke", this::revoke);
        server.createContext("/api/checkpoint", this::checkpoint);
        server.createContext("/api/leaves", this::leaves);
        server.createContext("/api/audit", this::audit);
        server.createContext("/api/verify", this::verify);
        server.createContext("/api/proof/", this::proof);
        server.createContext("/api/monitor", this::monitor);
        server.createContext("/api/attack", this::attack);
        server.createContext("/api/receipt/", this::receipt);
        server.createContext("/api/qr", this::qr);
    }

    public void start() {
        server.start();
        System.out.println("Bharat Trust Log running at http://localhost:8080");
    }

    private void serveStatic(HttpExchange exchange) throws IOException {
        String requestPath = exchange.getRequestURI().getPath();
        if (requestPath.equals("/") || requestPath.isBlank()) requestPath = "/index.html";
        Path file = Path.of("public").resolve(requestPath.substring(1)).normalize();
        if (!file.startsWith(Path.of("public").toAbsolutePath().normalize()) && !file.startsWith(Path.of("public").normalize())) {
            file = Path.of("public/index.html");
        }
        if (!Files.exists(file)) file = Path.of("public/index.html");
        byte[] bytes = Files.readAllBytes(file);
        String contentType = requestPath.endsWith(".css") ? "text/css" :
                requestPath.endsWith(".js") ? "application/javascript" : "text/html";
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) { out.write(bytes); }
    }

    private void stats(HttpExchange exchange) { handle(exchange, () -> store.stats()); }
    private void documents(HttpExchange exchange) { handle(exchange, store::documents); }
    private void leaves(HttpExchange exchange) { handle(exchange, store::leaves); }
    private void audit(HttpExchange exchange) { handle(exchange, store::auditEvents); }
    private void monitor(HttpExchange exchange) { handle(exchange, store::monitor); }

    private void document(HttpExchange exchange) {
        handle(exchange, () -> {
            String id = exchange.getRequestURI().getPath().substring("/api/document/".length());
            Map<String,Object> result = store.document(id);
            if (result == null) throw new NotFoundException();
            return result;
        });
    }

    private void issue(HttpExchange exchange) {
        handle(exchange, () -> {
            Map<String,Object> body = readJson(exchange);
            String department = String.valueOf(body.getOrDefault("department","REV"));
            body.put("category", body.getOrDefault("category","Income Certificate"));
            body.put("holder", body.getOrDefault("holder","Synthetic Citizen"));
            body.put("issuedAt", body.getOrDefault("issuedAt", Instant.now().toString()));
            return store.issue(department, body);
        });
    }

    private void correct(HttpExchange exchange) {
        handle(exchange, () -> {
            Map<String,Object> body = readJson(exchange);
            String id = String.valueOf(body.get("documentId"));
            Map<String,Object> changes = body.containsKey("changes") ? (Map<String,Object>) body.get("changes") : new LinkedHashMap<>();
            return store.correct(id, String.valueOf(body.getOrDefault("reason","Corrected synthetic information")), changes);
        });
    }

    private void revoke(HttpExchange exchange) {
        handle(exchange, () -> {
            Map<String,Object> body = readJson(exchange);
            return store.revoke(String.valueOf(body.get("documentId")), String.valueOf(body.getOrDefault("reason","Revoked synthetic record")));
        });
    }

    private void checkpoint(HttpExchange exchange) { handle(exchange, store::latestCheckpoint); }

    private void proof(HttpExchange exchange) {
        handle(exchange, () -> {
            String id = exchange.getRequestURI().getPath().substring("/api/proof/".length());
            Map<String,Object> doc = store.document(id);
            if (doc == null) throw new NotFoundException();
            List<String> hashes = store.leafHashes();
            int index = -1;
            for (int i = 0; i < hashes.size(); i++) if (hashes.get(i).equals(doc.get("recordHash"))) index = i;
            if (index < 0) throw new NotFoundException();
            MerkleTree tree = new MerkleTree(hashes);
            Map<String,Object> result = new LinkedHashMap<>();
            result.put("documentId", id);
            result.put("recordHash", doc.get("recordHash"));
            result.put("index", index);
            result.put("treeSize", hashes.size());
            result.put("root", tree.rootRfc6962());
            result.put("proof", tree.inclusionProof(index));
            result.put("checkpoint", store.latestCheckpoint());
            return result;
        });
    }

    private void verify(HttpExchange exchange) {
        handle(exchange, () -> {
            Map<String,Object> body = readJson(exchange);
            String id = String.valueOf(body.getOrDefault("documentId",""));
            Map<String,Object> doc = store.document(id);
            if (doc == null) return Map.of("status","NOT FOUND","documentId",id);
            if ("REVOKED".equals(doc.get("status"))) {
                Map<String,Object> response = verificationDetails(doc, "REVOKED");
                return response;
            }
            String recordHash = (String) doc.get("recordHash");
            Map<String,Object> data;
            try { data = JSON.readValue((String)doc.get("dataJson"), Map.class); }
            catch (Exception e) { return Map.of("status","TAMPERED","documentId",id,"evidence","Stored data is not valid JSON"); }
            String recomputed = Crypto.documentHash(data);
            if (!recomputed.equals(recordHash)) return Map.of("status","TAMPERED","documentId",id,"evidence","Canonical document hash mismatch");
            List<String> hashes = store.leafHashes();
            int index = -1;
            for (int i = 0; i < hashes.size(); i++) if (hashes.get(i).equals(recordHash)) index = i;
            if (index < 0) return Map.of("status","TAMPERED","documentId",id,"evidence","Record is absent from the transparency ledger");
            String root = new MerkleTree(hashes).rootRfc6962();
            Map<String,Object> checkpoint = store.latestCheckpoint();
            Map<String,Object> response = verificationDetails(doc, "VERIFIED");
            response.put("recordHash",recordHash);
            response.put("merkleRoot",root);
            response.put("checkpoint",checkpoint);
            return response;
        });
    }

    private Map<String,Object> verificationDetails(Map<String,Object> doc, String status) throws Exception {
        Map<String,Object> response = new LinkedHashMap<>();
        response.put("status", status);
        response.put("documentId", doc.get("id"));
        response.put("category", doc.get("category"));
        response.put("department", doc.get("department"));
        response.put("holder", doc.get("subjectName"));
        response.put("issuedAt", doc.get("issuedAt"));
        response.put("currentVersion", doc.get("currentVersion"));
        response.put("versions", doc.get("versions"));
        Map<String,Object> data = JSON.readValue((String) doc.get("dataJson"), Map.class);
        response.put("imageUrl", data.get("imageUrl"));
        return response;
    }

    private void attack(HttpExchange exchange) {
        handle(exchange, () -> store.attack(String.valueOf(readJson(exchange).getOrDefault("type","ledger"))));
    }

    private void receipt(HttpExchange exchange) {
        handle(exchange, () -> {
            String id = exchange.getRequestURI().getPath().substring("/api/receipt/".length());
            Map<String,Object> doc = store.document(id);
            if (doc == null) throw new NotFoundException();
            List<String> hashes = store.leafHashes();
            int index = -1;
            for (int i=0;i<hashes.size();i++) if (hashes.get(i).equals(doc.get("recordHash"))) index=i;
            if (index < 0) throw new IllegalStateException("Document hash is not present in the transparency ledger");
            Map<String,Object> receipt = new LinkedHashMap<>();
            receipt.put("documentId", id);
            receipt.put("recordHash", doc.get("recordHash"));
            receipt.put("recordSignature", doc.get("signature"));
            receipt.put("departmentPublicKey", store.departmentPublicKey(id));
            receipt.put("leafIndex", index);
            receipt.put("treeSize", hashes.size());
            receipt.put("merkleRoot", new MerkleTree(hashes).rootRfc6962());
            receipt.put("proof", new MerkleTree(hashes).inclusionProof(index));
            receipt.put("checkpoint", store.latestCheckpoint());
            receipt.put("offlineNotice", "Offline verification establishes inclusion relative to this supplied trusted checkpoint, not global log consistency.");
            return receipt;
        });
    }

    private void qr(HttpExchange exchange) {
        try {
            String data = exchange.getRequestURI().getQuery();
            if (data == null) data = "http://localhost:8080";
            if (data.startsWith("data=")) data = java.net.URLDecoder.decode(data.substring(5), StandardCharsets.UTF_8);
            BitMatrix matrix = new QRCodeWriter().encode(data, BarcodeFormat.QR_CODE, 280, 280);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(matrix, "PNG", out);
            byte[] bytes = out.toByteArray();
            exchange.getResponseHeaders().set("Content-Type","image/png");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream response = exchange.getResponseBody()) {
                response.write(bytes);
            }
        } catch (Exception e) { sendError(exchange, 500, e.getMessage()); }
    }

    private Map<String,Object> readJson(HttpExchange exchange) throws Exception {
        return JSON.readValue(exchange.getRequestBody(), Map.class);
    }

    private interface Work { Object run() throws Exception; }

    private void handle(HttpExchange exchange, Work work) {
        try {
            Object result = work.run();
            exchange.getResponseHeaders().set("Content-Type","application/json");
            byte[] bytes = JSON.writeValueAsBytes(result);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) { out.write(bytes); }
        } catch (NotFoundException e) {
            sendError(exchange,404,"NOT FOUND");
        } catch (Exception e) {
            sendError(exchange,500,e.getMessage());
        }
    }

    private void sendError(HttpExchange exchange, int code, String message) {
        try {
            byte[] bytes = JSON.writeValueAsBytes(Map.of("error", message == null ? "Request failed" : message));
            exchange.getResponseHeaders().set("Content-Type","application/json");
            exchange.sendResponseHeaders(code,bytes.length);
            try (OutputStream out=exchange.getResponseBody()) { out.write(bytes); }
        } catch (IOException ignored) {}
    }

    private static final class NotFoundException extends Exception {}

    public static void main(String[] args) throws Exception {
        new App().start();
    }
}
