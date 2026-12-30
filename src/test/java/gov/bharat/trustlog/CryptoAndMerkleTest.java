package gov.bharat.trustlog;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import static org.junit.jupiter.api.Assertions.*;

class CryptoAndMerkleTest {
    @Test void sha256AndEd25519Work() throws Exception {
        assertEquals(64, Crypto.sha256("test".getBytes()).length());
        KeyPair key = Crypto.generateEd25519KeyPair();
        String signature = Crypto.sign(key.getPrivate().getEncoded(), "message".getBytes());
        assertTrue(Crypto.verify(key.getPublic().getEncoded(), "message".getBytes(), signature));
        assertFalse(Crypto.verify(key.getPublic().getEncoded(), "changed".getBytes(), signature));
    }

    @Test void merkleRootAndOddTreeInclusionProof() throws Exception {
        String a = Crypto.sha256("a".getBytes());
        String b = Crypto.sha256("b".getBytes());
        String c = Crypto.sha256("c".getBytes());
        MerkleTree tree = new MerkleTree(List.of(a,b,c));
        String root = tree.rootRfc6962();
        assertNotEquals("", root);
        for (int i=0;i<3;i++) {
            var proof = tree.inclusionProof(i);
            assertTrue(MerkleTree.verifyInclusion(List.of(a,b,c).get(i), i, 3, proof, root));
        }
    }

    @Test void emptyAndSingleLeafRoots() throws Exception {
        assertEquals(64, new MerkleTree(List.of()).rootRfc6962().length());
        String leaf = Crypto.sha256("one".getBytes());
        assertNotEquals("", new MerkleTree(List.of(leaf)).rootRfc6962());
    }

    @Test void inclusionProofsVerifyAcrossLargerOddTree() throws Exception {
        List<String> leaves = new ArrayList<>();
        for (int i = 0; i < 29; i++) leaves.add(Crypto.sha256(("record-" + i).getBytes()));
        MerkleTree tree = new MerkleTree(leaves);
        for (int i = 0; i < leaves.size(); i++) {
            assertTrue(MerkleTree.verifyInclusion(leaves.get(i), i, leaves.size(),
                    tree.inclusionProof(i), tree.rootRfc6962()));
        }
    }

    @Test void issuedDocumentPersistsInSqlite(@TempDir Path tempDir) throws Exception {
        Path database = tempDir.resolve("trust-log.db");
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("documentId", "TEST-DB-001");
        input.put("category", "Income Certificate");
        input.put("holder", "Synthetic Database Test");

        try (DataStore store = new DataStore(database.toString())) {
            assertNotNull(store.issue("REV", input));
        }

        try (DataStore reopened = new DataStore(database.toString())) {
            Map<String, Object> saved = reopened.document("TEST-DB-001");
            assertNotNull(saved);
            assertEquals("TEST-DB-001", saved.get("id"));
            assertEquals(1, reopened.versions("TEST-DB-001").size());
        }
    }

    @Test void attackScenariosAreDetectedAndSandboxChangesAreRolledBack(@TempDir Path tempDir) throws Exception {
        try (DataStore store = new DataStore(tempDir.resolve("attack-test.db").toString())) {
            for (String scenario : List.of("database", "deletion", "backdating", "ledger", "reorder", "split-view")) {
                Map<String,Object> result = store.attack(scenario);
                @SuppressWarnings("unchecked")
                List<Map<String,Object>> detections = (List<Map<String,Object>>) result.get("detection");
                assertTrue(detections.stream().anyMatch(alert -> scenario.equals(alert.get("attackCategory")
                        .toString().toLowerCase().replace(" ", "-")) ||
                        (scenario.equals("database") && "DATABASE MODIFICATION".equals(alert.get("attackCategory"))) ||
                        (scenario.equals("deletion") && "RECORD DELETION".equals(alert.get("attackCategory"))) ||
                        (scenario.equals("backdating") && "BACKDATED METADATA".equals(alert.get("attackCategory"))) ||
                        (scenario.equals("ledger") && "LEDGER ALTERATION".equals(alert.get("attackCategory"))) ||
                        (scenario.equals("reorder") && "RECORD REORDERING".equals(alert.get("attackCategory"))) ||
                        (scenario.equals("split-view") && "SPLIT VIEW".equals(alert.get("attackCategory")))));
                assertEquals(true, result.get("sandboxRolledBack"));
                assertNotNull(store.document("BTL-0001"));
                assertEquals("CLEAR", store.monitor().get(0).get("detectionStatus"));
            }
        }
    }
}
