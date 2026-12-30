package gov.bharat.trustlog;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.TreeMap;

public final class Crypto {
    private static final ObjectMapper JSON = new ObjectMapper()
            .configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);

    public static String sha256(byte[] input) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(input);
        return hex(digest);
    }

    public static String canonical(Object value) throws Exception {
        return JSON.writeValueAsString(new TreeMap<>(JSON.convertValue(value, Map.class)));
    }

    public static String documentHash(Map<String, Object> document) throws Exception {
        return sha256(canonical(document).getBytes(StandardCharsets.UTF_8));
    }

    public static KeyPair generateEd25519KeyPair() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    public static String sign(byte[] privateKey, byte[] data) throws Exception {
        KeyFactory factory = KeyFactory.getInstance("Ed25519");
        Signature signature = Signature.getInstance("Ed25519");
        signature.initSign(factory.generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(privateKey)));
        signature.update(data);
        return Base64.getEncoder().encodeToString(signature.sign());
    }

    public static boolean verify(byte[] publicKey, byte[] data, String signatureBase64) {
        try {
            KeyFactory factory = KeyFactory.getInstance("Ed25519");
            Signature signature = Signature.getInstance("Ed25519");
            signature.initVerify(factory.generatePublic(new java.security.spec.X509EncodedKeySpec(publicKey)));
            signature.update(data);
            return signature.verify(Base64.getDecoder().decode(signatureBase64));
        } catch (Exception e) {
            return false;
        }
    }

    public static String b64(byte[] value) {
        return Base64.getEncoder().encodeToString(value);
    }

    public static byte[] unb64(String value) {
        return Base64.getDecoder().decode(value);
    }

    public static byte[] hex(String value) {
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    public static String hex(byte[] value) {
        StringBuilder result = new StringBuilder(value.length * 2);
        for (byte b : value) result.append(String.format("%02x", b & 0xff));
        return result.toString();
    }

    public static byte[] hexBytes(String value) {
        return hex(value);
    }

    public static Instant now() {
        return Instant.now();
    }
}
