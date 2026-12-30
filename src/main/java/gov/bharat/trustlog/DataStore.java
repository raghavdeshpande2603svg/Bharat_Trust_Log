package gov.bharat.trustlog;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.sql.*;
import java.time.Instant;
import java.util.*;

public final class DataStore implements AutoCloseable {
    private final Connection connection;
    private final ObjectMapper mapper = new ObjectMapper();
    private final KeyPair logKey;
    private final Map<String, KeyPair> departmentKeys = new HashMap<>();

    public DataStore(String dbPath) throws Exception {
        Files.createDirectories(Path.of(dbPath).toAbsolutePath().getParent());
        connection = DriverManager.getConnection("jdbc:sqlite:" + dbPath);
        createSchema();
        logKey = Crypto.generateEd25519KeyPair();
        seed();
    }

    public KeyPair logKey() { return logKey; }

    public String departmentPublicKey(String documentId) throws Exception {
        return Crypto.b64(departmentKey(documentId).getPublic().getEncoded());
    }

    private void createSchema() throws SQLException {
        String sql = """
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS departments(id TEXT PRIMARY KEY,name TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS documents(id TEXT PRIMARY KEY, department_id TEXT NOT NULL, category TEXT NOT NULL,
              subject_name TEXT NOT NULL, data_json TEXT NOT NULL, record_hash TEXT NOT NULL, signature TEXT NOT NULL,
              status TEXT NOT NULL, issued_at TEXT NOT NULL, current_version INTEGER NOT NULL,
              FOREIGN KEY(department_id) REFERENCES departments(id));
            CREATE TABLE IF NOT EXISTS document_versions(id INTEGER PRIMARY KEY AUTOINCREMENT, document_id TEXT NOT NULL,
              version INTEGER NOT NULL, record_hash TEXT NOT NULL, previous_hash TEXT, reason TEXT, event_type TEXT NOT NULL,
              issued_at TEXT NOT NULL, FOREIGN KEY(document_id) REFERENCES documents(id));
            CREATE TABLE IF NOT EXISTS transparency_leaves(seq INTEGER PRIMARY KEY, document_id TEXT NOT NULL,
              record_hash TEXT NOT NULL, leaf_hash TEXT NOT NULL, event_type TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS signed_checkpoints(tree_size INTEGER PRIMARY KEY, merkle_root TEXT NOT NULL,
              timestamp TEXT NOT NULL, log_id TEXT NOT NULL, signature TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS audit_events(id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL,
              document_id TEXT, evidence TEXT, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS monitor_alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, attack_category TEXT,
              affected_record_id TEXT, expected_hash TEXT, observed_hash TEXT, evidence TEXT,
              detection_status TEXT, detected_at TEXT NOT NULL);
            """;
        try (Statement statement = connection.createStatement()) {
            for (String section : sql.split(";\\s*")) if (!section.isBlank()) statement.execute(section);
        }
    }

    private void seed() throws Exception {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT COUNT(*) FROM documents")) {
            rs.next();
            if (rs.getInt(1) > 0) return;
        }
        for (String[] dept : new String[][]{
                {"REV", "Revenue Department"}, {"MUN", "Municipal Corporation"},
                {"EDU", "Education Department"}, {"RTI", "Public Information / RTI Department"}}) {
            execute("INSERT INTO departments(id,name) VALUES(?,?)", dept[0], dept[1]);
            departmentKeys.put(dept[0], Crypto.generateEd25519KeyPair());
        }
        String[] categories = {"Income Certificate","Domicile Certificate","Land Record Extract","Birth Certificate","RTI Response","Government Licence"};
        String[] depts = {"REV","MUN","REV","EDU","RTI","MUN"};
        for (int i = 1; i <= 24; i++) {
            int categoryIndex = (i - 1) % categories.length;
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("documentId", "BTL-" + String.format("%04d", i));
            data.put("category", categories[categoryIndex]);
            data.put("holder", "Synthetic Citizen " + i);
            data.put("department", depts[(i - 1) % depts.length]);
            data.put("issuedAt", Instant.now().minusSeconds((25L - i) * 3600).toString());
            data.put("version", 1);
            issue(depts[(i - 1) % depts.length], data);
        }
        correct("BTL-0003", "Name and address standardized", Map.of("holder", "Synthetic Citizen 3 (Corrected)"));
        revoke("BTL-0006", "Demonstration revocation");
    }

    public synchronized Map<String, Object> issue(String departmentId, Map<String, Object> data) throws Exception {
        String id = (String) data.getOrDefault("documentId", "BTL-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase());
        data.put("documentId", id);
        data.putIfAbsent("issuedAt", Instant.now().toString());
        data.put("version", 1);
        String recordHash = Crypto.documentHash(data);
        KeyPair deptKey = departmentKeys.computeIfAbsent(departmentId, k -> {
            try { return Crypto.generateEd25519KeyPair(); } catch (Exception e) { throw new RuntimeException(e); }
        });
        String signature = Crypto.sign(deptKey.getPrivate().getEncoded(), recordHash.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        execute("INSERT OR REPLACE INTO documents(id,department_id,category,subject_name,data_json,record_hash,signature,status,issued_at,current_version) VALUES(?,?,?,?,?,?,?,?,?,?)",
                id, departmentId, data.get("category"), data.get("holder"), mapper.writeValueAsString(data), recordHash, signature,
                "ISSUED", data.get("issuedAt"), 1);
        execute("INSERT INTO document_versions(document_id,version,record_hash,previous_hash,reason,event_type,issued_at) VALUES(?,?,?,?,?,?,?)",
                id, 1, recordHash, null, "Original issuance", "ISSUED", data.get("issuedAt"));
        appendLeaf(id, recordHash, "ISSUED");
        audit("ISSUED", id, "Record issued and appended to transparency ledger");
        return document(id);
    }

    public synchronized Map<String, Object> correct(String documentId, String reason, Map<String, Object> changes) throws Exception {
        Map<String, Object> doc = document(documentId);
        if (doc == null) throw new IllegalArgumentException("Document not found");
        Map<String, Object> data = mapper.readValue((String) doc.get("dataJson"), Map.class);
        data.putAll(changes);
        int version = ((Number) doc.get("currentVersion")).intValue() + 1;
        data.put("version", version);
        data.put("correctedAt", Instant.now().toString());
        String previousHash = (String) doc.get("recordHash");
        String recordHash = Crypto.documentHash(data);
        String signature = Crypto.sign(departmentKey(documentId).getPrivate().getEncoded(), recordHash.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        execute("UPDATE documents SET data_json=?,record_hash=?,signature=?,status='CORRECTED',current_version=? WHERE id=?",
                mapper.writeValueAsString(data), recordHash, signature, version, documentId);
        execute("INSERT INTO document_versions(document_id,version,record_hash,previous_hash,reason,event_type,issued_at) VALUES(?,?,?,?,?,?,?)",
                documentId, version, recordHash, previousHash, reason, "CORRECTED", Instant.now().toString());
        appendLeaf(documentId, recordHash, "CORRECTED");
        audit("CORRECTED", documentId, reason);
        return document(documentId);
    }

    public synchronized Map<String, Object> revoke(String documentId, String reason) throws Exception {
        Map<String, Object> doc = document(documentId);
        if (doc == null) throw new IllegalArgumentException("Document not found");
        String recordHash = "REVOCATION-" + UUID.randomUUID();
        recordHash = Crypto.documentHash(Map.of("documentId", documentId, "event", "REVOKED", "reason", reason, "timestamp", Instant.now().toString()));
        execute("UPDATE documents SET status='REVOKED',current_version=? WHERE id=?",
                ((Number) doc.get("currentVersion")).intValue() + 1, documentId);
        execute("INSERT INTO document_versions(document_id,version,record_hash,previous_hash,reason,event_type,issued_at) VALUES(?,?,?,?,?,?,?)",
                documentId, ((Number) doc.get("currentVersion")).intValue() + 1, recordHash, doc.get("recordHash"), reason, "REVOKED", Instant.now().toString());
        appendLeaf(documentId, recordHash, "REVOKED");
        audit("REVOKED", documentId, reason);
        return document(documentId);
    }

    private KeyPair departmentKey(String documentId) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT department_id FROM documents WHERE id=?")) {
            ps.setString(1, documentId);
            ResultSet rs = ps.executeQuery();
            if (rs.next()) return departmentKeys.computeIfAbsent(rs.getString(1), k -> {
                try { return Crypto.generateEd25519KeyPair(); } catch (Exception e) { throw new RuntimeException(e); }
            });
        }
        throw new IllegalArgumentException("Document not found");
    }

    private void appendLeaf(String documentId, String recordHash, String eventType) throws Exception {
        int seq = 1;
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT COALESCE(MAX(seq),0)+1 FROM transparency_leaves")) {
            rs.next(); seq = rs.getInt(1);
        }
        byte[] leafHash = MerkleTree.leafHash(Crypto.hexBytes(recordHash));
        execute("INSERT INTO transparency_leaves(seq,document_id,record_hash,leaf_hash,event_type,created_at) VALUES(?,?,?,?,?,?)",
                seq, documentId, recordHash, Crypto.hex(leafHash), eventType, Instant.now().toString());
        createCheckpoint();
    }

    public synchronized Map<String, Object> createCheckpoint() throws Exception {
        List<String> hashes = leafHashes();
        MerkleTree tree = new MerkleTree(hashes);
        String root = tree.rootRfc6962();
        int size = hashes.size();
        String timestamp = Instant.now().toString();
        String checkpointData = "BTL-GOV|" + size + "|" + root + "|" + timestamp;
        String signature = Crypto.sign(logKey.getPrivate().getEncoded(), checkpointData.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        execute("INSERT OR REPLACE INTO signed_checkpoints(tree_size,merkle_root,timestamp,log_id,signature) VALUES(?,?,?,?,?)",
                size, root, timestamp, "BTL-GOV", signature);
        return Map.of("treeSize", size, "merkleRoot", root, "timestamp", timestamp, "logId", "BTL-GOV",
                "signature", signature, "publicKey", Crypto.b64(logKey.getPublic().getEncoded()));
    }

    public List<String> leafHashes() throws SQLException {
        List<String> hashes = new ArrayList<>();
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT record_hash FROM transparency_leaves ORDER BY seq")) {
            while (rs.next()) hashes.add(rs.getString(1));
        }
        return hashes;
    }

    public Map<String, Object> document(String id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("SELECT d.*, de.name FROM documents d JOIN departments de ON de.id=d.department_id WHERE UPPER(d.id)=UPPER(?)")) {
            ps.setString(1, id);
            ResultSet rs = ps.executeQuery();
            if (!rs.next()) return null;
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("id", rs.getString("id"));
            result.put("departmentId", rs.getString("department_id"));
            result.put("department", rs.getString("name"));
            result.put("category", rs.getString("category"));
            result.put("subjectName", rs.getString("subject_name"));
            result.put("dataJson", rs.getString("data_json"));
            result.put("recordHash", rs.getString("record_hash"));
            result.put("signature", rs.getString("signature"));
            result.put("status", rs.getString("status"));
            result.put("issuedAt", rs.getString("issued_at"));
            result.put("currentVersion", rs.getInt("current_version"));
            result.put("versions", versions(id));
            return result;
        }
    }

    public List<Map<String, Object>> documents() throws SQLException {
        List<Map<String, Object>> result = new ArrayList<>();
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT id FROM documents ORDER BY issued_at DESC")) {
            while (rs.next()) result.add(document(rs.getString(1)));
        }
        return result;
    }

    public List<Map<String,Object>> versions(String id) throws SQLException {
        List<Map<String,Object>> result = new ArrayList<>();
        try (PreparedStatement ps = connection.prepareStatement("SELECT * FROM document_versions WHERE document_id=? ORDER BY version")) {
            ps.setString(1, id);
            ResultSet rs = ps.executeQuery();
            while (rs.next()) {
                Map<String,Object> v = new LinkedHashMap<>();
                v.put("version", rs.getInt("version"));
                v.put("recordHash", rs.getString("record_hash"));
                v.put("previousHash", rs.getString("previous_hash"));
                v.put("reason", rs.getString("reason"));
                v.put("eventType", rs.getString("event_type"));
                v.put("issuedAt", rs.getString("issued_at"));
                result.add(v);
            }
        }
        return result;
    }

    public Map<String, Object> stats() throws SQLException {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("documents", scalar("SELECT COUNT(*) FROM documents"));
        s.put("leaves", scalar("SELECT COUNT(*) FROM transparency_leaves"));
        s.put("departments", scalar("SELECT COUNT(*) FROM departments"));
        s.put("amendments", scalar("SELECT COUNT(*) FROM document_versions WHERE event_type='CORRECTED'"));
        s.put("revocations", scalar("SELECT COUNT(*) FROM document_versions WHERE event_type='REVOKED'"));
        return s;
    }

    public Map<String, Object> latestCheckpoint() throws Exception {
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT * FROM signed_checkpoints ORDER BY tree_size DESC LIMIT 1")) {
            if (!rs.next()) return createCheckpoint();
            Map<String,Object> c = new LinkedHashMap<>();
            c.put("treeSize", rs.getInt("tree_size"));
            c.put("merkleRoot", rs.getString("merkle_root"));
            c.put("timestamp", rs.getString("timestamp"));
            c.put("logId", rs.getString("log_id"));
            c.put("signature", rs.getString("signature"));
            c.put("publicKey", Crypto.b64(logKey.getPublic().getEncoded()));
            String checkpointData = c.get("logId") + "|" + c.get("treeSize") + "|" + c.get("merkleRoot") + "|" + c.get("timestamp");
            c.put("signatureValid", Crypto.verify(logKey.getPublic().getEncoded(), checkpointData.getBytes(java.nio.charset.StandardCharsets.UTF_8), (String)c.get("signature")));
            return c;
        }
    }

    public List<Map<String,Object>> leaves() throws SQLException {
        List<Map<String,Object>> result = new ArrayList<>();
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT * FROM transparency_leaves ORDER BY seq DESC LIMIT 100")) {
            while (rs.next()) {
                Map<String,Object> v = new LinkedHashMap<>();
                v.put("seq", rs.getInt("seq"));
                v.put("documentId", rs.getString("document_id"));
                v.put("recordHash", rs.getString("record_hash"));
                v.put("leafHash", rs.getString("leaf_hash"));
                v.put("eventType", rs.getString("event_type"));
                v.put("createdAt", rs.getString("created_at"));
                result.add(v);
            }
        }
        return result;
    }

    public List<Map<String,Object>> auditEvents() throws SQLException {
        List<Map<String,Object>> result = new ArrayList<>();
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT * FROM audit_events ORDER BY id DESC LIMIT 50")) {
            while (rs.next()) {
                Map<String,Object> v = new LinkedHashMap<>();
                v.put("eventType", rs.getString("event_type"));
                v.put("documentId", rs.getString("document_id"));
                v.put("evidence", rs.getString("evidence"));
                v.put("createdAt", rs.getString("created_at"));
                result.add(v);
            }
        }
        return result;
    }

    public List<Map<String,Object>> monitor() throws Exception {
        List<Map<String,Object>> alerts = evaluateIntegrity();
        storeAlerts(alerts);
        return alerts.isEmpty() ? List.of(Map.of("detectionStatus","CLEAR","evidence","All reconciled cryptographic checks passed","detectedAt",Instant.now().toString()))
                : alerts;
    }

    private List<Map<String,Object>> evaluateIntegrity() throws Exception {
        List<Map<String,Object>> alerts = new ArrayList<>();
        Map<String,Object> checkpoint = latestCheckpoint();
        List<String> hashes = leafHashes();
        String actualRoot = new MerkleTree(hashes).rootRfc6962();
        if (!actualRoot.equals(checkpoint.get("merkleRoot"))) {
            alerts.add(alert("LEDGER ALTERATION", null, (String)checkpoint.get("merkleRoot"), actualRoot,
                    "Recomputed ledger root differs from the signed checkpoint"));
        }
        if (Boolean.FALSE.equals(checkpoint.get("signatureValid"))) {
            alerts.add(alert("INVALID CHECKPOINT SIGNATURE", null, "Valid Ed25519 signature",
                    "Invalid signature", "The latest checkpoint signature did not verify with the active log public key"));
        }

        int expectedSequence = 1;
        boolean reportedOrderingFailure = false;
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT seq,document_id,record_hash,leaf_hash FROM transparency_leaves ORDER BY seq")) {
            while (rs.next()) {
                int sequence = rs.getInt("seq");
                String recordId = rs.getString("document_id");
                String recordHash = rs.getString("record_hash");
                if (sequence != expectedSequence && !reportedOrderingFailure) {
                    alerts.add(alert("RECORD REORDERING", recordId, String.valueOf(expectedSequence),
                            String.valueOf(sequence), "Transparency leaf sequence is not contiguous and ordered"));
                    reportedOrderingFailure = true;
                }
                expectedSequence++;
                if (recordHash == null || !recordHash.matches("[0-9a-fA-F]{64}")) {
                    alerts.add(alert("MODIFIED HASH", recordId, "64-character SHA-256", String.valueOf(recordHash),
                            "Transparency leaf contains an invalid record hash"));
                    continue;
                }
                String expectedLeaf = Crypto.hex(MerkleTree.leafHash(Crypto.hexBytes(recordHash)));
                String observedLeaf = rs.getString("leaf_hash");
                if (!expectedLeaf.equalsIgnoreCase(observedLeaf)) {
                    alerts.add(alert("LEAF HASH MISMATCH", recordId, expectedLeaf, observedLeaf,
                            "Stored leaf digest does not match the record hash"));
                }
            }
        }

        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT id,data_json,record_hash,issued_at FROM documents")) {
            while (rs.next()) {
                String id = rs.getString("id");
                String storedHash = rs.getString("record_hash");
                Map<String,Object> data = mapper.readValue(rs.getString("data_json"), Map.class);
                String computedHash = Crypto.documentHash(data);
                if (!computedHash.equals(storedHash)) {
                    alerts.add(alert("DATABASE MODIFICATION", id, storedHash, computedHash,
                            "Canonical document data no longer matches its issued SHA-256 hash"));
                }
                String documentTimestamp = String.valueOf(data.get("issuedAt"));
                if (!Objects.equals(documentTimestamp, rs.getString("issued_at"))) {
                    alerts.add(alert("BACKDATED METADATA", id, documentTimestamp, rs.getString("issued_at"),
                            "Database issuance timestamp differs from canonical signed document data"));
                }
            }
        }

        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("""
                     SELECT docs.id,docs.issued_at,versions.issued_at
                     FROM documents docs
                     JOIN document_versions versions ON versions.document_id=docs.id AND versions.version=1
                     """)) {
            while (rs.next()) {
                if (!Objects.equals(rs.getString(2), rs.getString(3))) {
                    alerts.add(alert("BACKDATED METADATA", rs.getString(1), rs.getString(3), rs.getString(2),
                            "Department record issuance time differs from the immutable original version timestamp"));
                }
            }
        }

        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("""
                     SELECT DISTINCT versions.document_id
                     FROM document_versions versions
                     LEFT JOIN documents docs ON docs.id=versions.document_id
                     WHERE docs.id IS NULL
                     """)) {
            while (rs.next()) {
                String id = rs.getString(1);
                alerts.add(alert("RECORD DELETION", id, "Document row present", "Missing",
                        "A version-history entry exists without its department record"));
            }
        }
        return alerts;
    }

    private void storeAlerts(List<Map<String,Object>> alerts) throws SQLException {
        execute("DELETE FROM monitor_alerts");
        for (Map<String,Object> item : alerts) {
            execute("INSERT INTO monitor_alerts(attack_category,affected_record_id,expected_hash,observed_hash,evidence,detection_status,detected_at) VALUES(?,?,?,?,?,?,?)",
                    item.get("attackCategory"), item.get("affectedRecordId"), item.get("expectedHash"), item.get("observedHash"),
                    item.get("evidence"), item.get("detectionStatus"), item.get("detectedAt"));
        }
    }

    public Map<String,Object> alert(String category, String recordId, String expected, String observed, String evidence) {
        Map<String,Object> alert = new LinkedHashMap<>();
        alert.put("attackCategory", category);
        alert.put("affectedRecordId", recordId);
        alert.put("expectedHash", expected);
        alert.put("observedHash", observed);
        alert.put("evidence", evidence);
        alert.put("detectionStatus", "ALERT");
        alert.put("detectedAt", Instant.now().toString());
        return alert;
    }

    public List<Map<String,Object>> alerts() throws SQLException {
        List<Map<String,Object>> result = new ArrayList<>();
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery("SELECT * FROM monitor_alerts ORDER BY id DESC")) {
            while (rs.next()) {
                Map<String,Object> v = new LinkedHashMap<>();
                v.put("attackCategory", rs.getString("attack_category"));
                v.put("affectedRecordId", rs.getString("affected_record_id"));
                v.put("expectedHash", rs.getString("expected_hash"));
                v.put("observedHash", rs.getString("observed_hash"));
                v.put("evidence", rs.getString("evidence"));
                v.put("detectionStatus", rs.getString("detection_status"));
                v.put("detectedAt", rs.getString("detected_at"));
                result.add(v);
            }
        }
        return result;
    }

    public Map<String,Object> attack(String type) throws Exception {
        String scenario = type.toLowerCase(Locale.ROOT);
        if (!Set.of("database", "deletion", "backdating", "ledger", "reorder", "split-view").contains(scenario)) {
            throw new IllegalArgumentException("Unknown attack scenario: " + type);
        }
        String targetId = firstSyntheticDocumentId();
        List<Map<String,Object>> detections;
        Map<String,Object> conflictingViews = null;
        boolean originalAutoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            Savepoint savepoint = connection.setSavepoint("attack_simulation");
            try {
                switch (scenario) {
                    case "database" -> mutateDocumentForAttack(targetId, false);
                    case "backdating" -> mutateDocumentForAttack(targetId, true);
                    case "deletion" -> {
                        try (Statement statement = connection.createStatement()) {
                            statement.execute("PRAGMA defer_foreign_keys=ON");
                        }
                        execute("DELETE FROM documents WHERE id=?", targetId);
                    }
                    case "ledger" -> execute("UPDATE transparency_leaves SET record_hash=? WHERE seq=(SELECT MIN(seq) FROM transparency_leaves)",
                            "b".repeat(64));
                    case "reorder" -> execute("UPDATE transparency_leaves SET seq=-seq");
                    case "split-view" -> conflictingViews = conflictingViews();
                    default -> throw new IllegalArgumentException("Unknown attack scenario: " + type);
                }
                detections = evaluateIntegrity();
                if ("split-view".equals(scenario)) {
                    detections.add(alert("SPLIT VIEW", targetId,
                            (String)conflictingViews.get("firstRoot"), (String)conflictingViews.get("secondRoot"),
                            "Two different roots were signed for the same tree size and timestamp"));
                }
            } finally {
                connection.rollback(savepoint);
                connection.releaseSavepoint(savepoint);
            }
            connection.commit();
        } catch (Exception e) {
            connection.rollback();
            throw e;
        } finally {
            connection.setAutoCommit(originalAutoCommit);
        }
        storeAlerts(detections);
        String evidence = detections.isEmpty() ? "No attack evidence was produced" :
                detections.get(0).get("evidence").toString();
        audit("ATTACK_SIMULATION", targetId, scenario + ": " + evidence);
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("outcome", attackOutcome(scenario));
        result.put("affectedRecordId", targetId);
        result.put("detection", detections);
        if (conflictingViews != null) result.put("conflictingCheckpoints", conflictingViews);
        result.put("sandboxRolledBack", true);
        return result;
    }

    private String firstSyntheticDocumentId() throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT id FROM documents ORDER BY id LIMIT 1")) {
            if (!rs.next()) throw new IllegalStateException("No synthetic records are available for the attack sandbox");
            return rs.getString(1);
        }
    }

    private void mutateDocumentForAttack(String documentId, boolean backdate) throws Exception {
        Map<String,Object> document = document(documentId);
        Map<String,Object> data = mapper.readValue((String)document.get("dataJson"), Map.class);
        if (backdate) data.put("issuedAt", "1900-01-01T00:00:00Z");
        else data.put("holder", "Tampered Synthetic Citizen");
        execute("UPDATE documents SET data_json=?,issued_at=? WHERE id=?",
                mapper.writeValueAsString(data), data.get("issuedAt"), documentId);
    }

    private Map<String,Object> conflictingViews() throws Exception {
        Map<String,Object> checkpoint = latestCheckpoint();
        int treeSize = ((Number)checkpoint.get("treeSize")).intValue();
        String firstRoot = (String)checkpoint.get("merkleRoot");
        String secondRoot = Crypto.sha256(("split-view|" + treeSize + "|" + firstRoot).getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String timestamp = (String)checkpoint.get("timestamp");
        String firstPayload = "BTL-GOV|" + treeSize + "|" + firstRoot + "|" + timestamp;
        String secondPayload = "BTL-GOV|" + treeSize + "|" + secondRoot + "|" + timestamp;
        String firstSignature = Crypto.sign(logKey.getPrivate().getEncoded(), firstPayload.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        String secondSignature = Crypto.sign(logKey.getPrivate().getEncoded(), secondPayload.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("treeSize", treeSize);
        result.put("timestamp", timestamp);
        result.put("firstRoot", firstRoot);
        result.put("firstSignatureValid", Crypto.verify(logKey.getPublic().getEncoded(),
                firstPayload.getBytes(java.nio.charset.StandardCharsets.UTF_8), firstSignature));
        result.put("secondRoot", secondRoot);
        result.put("secondSignatureValid", Crypto.verify(logKey.getPublic().getEncoded(),
                secondPayload.getBytes(java.nio.charset.StandardCharsets.UTF_8), secondSignature));
        return result;
    }

    private String attackOutcome(String type) {
        return switch (type) {
            case "database" -> "Modified synthetic document JSON without changing its issued record hash";
            case "deletion" -> "Temporarily removed a synthetic department record while retaining its ledger history";
            case "backdating" -> "Temporarily changed the synthetic record issuance timestamp to 1900";
            case "ledger" -> "Temporarily replaced one synthetic ledger record hash";
            case "reorder" -> "Temporarily reversed synthetic transparency leaf sequence numbers";
            case "split-view" -> "Created two conflicting signed roots for the same checkpoint size and timestamp";
            default -> throw new IllegalArgumentException("Unknown attack scenario: " + type);
        };
    }

    public void audit(String type, String documentId, String evidence) throws SQLException {
        execute("INSERT INTO audit_events(event_type,document_id,evidence,created_at) VALUES(?,?,?,?)",
                type, documentId, evidence, Instant.now().toString());
    }

    private int scalar(String sql) throws SQLException {
        try (Statement statement = connection.createStatement(); ResultSet rs = statement.executeQuery(sql)) {
            rs.next(); return rs.getInt(1);
        }
    }

    private void execute(String sql, Object... params) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) ps.setObject(i + 1, params[i]);
            ps.executeUpdate();
        }
    }

    @Override public void close() throws Exception { connection.close(); }
}
