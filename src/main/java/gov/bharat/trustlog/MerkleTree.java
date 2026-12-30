package gov.bharat.trustlog;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class MerkleTree {
    public record ProofStep(String hash, String direction) {}

    private final List<String> leaves;

    public MerkleTree(List<String> recordHashes) {
        this.leaves = new ArrayList<>(recordHashes);
    }

    public static byte[] leafHash(byte[] recordHash) throws Exception {
        byte[] data = new byte[1 + recordHash.length];
        data[0] = 0x00;
        System.arraycopy(recordHash, 0, data, 1, recordHash.length);
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public static byte[] nodeHash(byte[] left, byte[] right) throws Exception {
        byte[] data = ByteBuffer.allocate(1 + left.length + right.length).put((byte) 0x01).put(left).put(right).array();
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public String root() throws Exception {
        if (leaves.isEmpty()) return Crypto.hex(MessageDigest.getInstance("SHA-256").digest(new byte[0]));
        List<byte[]> layer = new ArrayList<>();
        for (String recordHash : leaves) layer.add(leafHash(Crypto.hexBytes(recordHash)));
        while (layer.size() > 1) {
            if (layer.size() % 2 == 1) {
                // RFC 6962 split mode is implemented by subtreeRoot, not this flat duplicate rule.
            }
            List<byte[]> next = new ArrayList<>();
            int i = 0;
            while (i + 1 < layer.size()) {
                next.add(nodeHash(layer.get(i), layer.get(i + 1)));
                i += 2;
            }
            if (i < layer.size()) next.add(layer.get(i));
            layer = next;
        }
        return Crypto.hex(layer.get(0));
    }

    public String rootRfc6962() throws Exception {
        if (leaves.isEmpty()) return Crypto.hex(MessageDigest.getInstance("SHA-256").digest(new byte[0]));
        byte[][] values = new byte[leaves.size()][];
        for (int i = 0; i < leaves.size(); i++) values[i] = leafHash(Crypto.hexBytes(leaves.get(i)));
        return Crypto.hex(subtreeRoot(values, 0, values.length));
    }

    private byte[] subtreeRoot(byte[][] leaves, int start, int size) throws Exception {
        if (size == 1) return leaves[start];
        int k = largestPowerOfTwoLessThan(size);
        byte[] left = subtreeRoot(leaves, start, k);
        byte[] right = subtreeRoot(leaves, start + k, size - k);
        return nodeHash(left, right);
    }

    public List<ProofStep> inclusionProof(int index) throws Exception {
        if (index < 0 || index >= leaves.size()) throw new IllegalArgumentException("Leaf index out of range");
        byte[][] values = new byte[leaves.size()][];
        for (int i = 0; i < leaves.size(); i++) values[i] = leafHash(Crypto.hexBytes(leaves.get(i)));
        List<ProofStep> proof = new ArrayList<>();
        buildProof(values, 0, values.length, index, proof);
        Collections.reverse(proof);
        return proof;
    }

    private void buildProof(byte[][] leaves, int start, int size, int index, List<ProofStep> proof) throws Exception {
        if (size == 1) return;
        int k = largestPowerOfTwoLessThan(size);
        if (index < k) {
            proof.add(new ProofStep(Crypto.hex(subtreeRoot(leaves, start + k, size - k)), "right"));
            buildProof(leaves, start, k, index, proof);
        } else {
            proof.add(new ProofStep(Crypto.hex(subtreeRoot(leaves, start, k)), "left"));
            buildProof(leaves, start + k, size - k, index - k, proof);
        }
    }

    public static boolean verifyInclusion(String recordHash, int index, int size, List<ProofStep> proof, String expectedRoot) throws Exception {
        byte[] hash = leafHash(Crypto.hexBytes(recordHash));
        int position = index;
        int width = size;
        for (ProofStep step : proof) {
            byte[] sibling = Crypto.hexBytes(step.hash());
            if ("left".equalsIgnoreCase(step.direction())) {
                hash = nodeHash(sibling, hash);
            } else {
                hash = nodeHash(hash, sibling);
            }
        }
        return Crypto.hex(hash).equalsIgnoreCase(expectedRoot);
    }

    private static int largestPowerOfTwoLessThan(int n) {
        int k = 1;
        while (k * 2 < n) k *= 2;
        return k;
    }
}
