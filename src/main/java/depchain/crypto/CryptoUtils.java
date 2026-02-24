package depchain.crypto;

import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Utility class for all cryptographic operations.
 * Uses Java's built-in cryptographic providers.
 */
public class CryptoUtils {
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final String KEY_ALGORITHM = "RSA";
    private static final String HASH_ALGORITHM = "SHA-256";
    private static final int KEY_SIZE = 2048;
    private static final int SIGNATURE_SIZE = 256; // bytes for RSA 2048
    
    private CryptoUtils() {} // Prevent instantiation
    
    /**
     * Generate a new RSA key pair
     */
    public static KeyPair generateKeyPair() throws NoSuchAlgorithmException {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance(KEY_ALGORITHM);
        keyGen.initialize(KEY_SIZE, new SecureRandom());
        return keyGen.generateKeyPair();
    }
    
    /**
     * Sign data with private key
     */
    public static byte[] sign(byte[] data, PrivateKey privateKey) 
            throws SignatureException, InvalidKeyException, NoSuchAlgorithmException {
        Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
        signature.initSign(privateKey);
        signature.update(data);
        return signature.sign();
    }
    
    /**
     * Verify signature with public key
     */
    public static boolean verify(byte[] data, byte[] signatureBytes, PublicKey publicKey) 
            throws SignatureException, InvalidKeyException, NoSuchAlgorithmException {
        Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
        signature.initVerify(publicKey);
        signature.update(data);
        return signature.verify(signatureBytes);
    }
    
    /**
     * Compute SHA-256 hash of data
     */
    public static byte[] hash(byte[] data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance(HASH_ALGORITHM);
        return digest.digest(data);
    }
    
    /**
     * Convert public key to Base64 string for storage
     */
    public static String publicKeyToString(PublicKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }
    
    /**
     * Convert private key to Base64 string for storage
     */
    public static String privateKeyToString(PrivateKey key) {
        return Base64.getEncoder().encodeToString(key.getEncoded());
    }
    
    /**
     * Restore public key from Base64 string
     */
    public static PublicKey stringToPublicKey(String keyStr) 
            throws Exception {
        byte[] keyBytes = Base64.getDecoder().decode(keyStr);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(KEY_ALGORITHM);
        return keyFactory.generatePublic(spec);
    }
    
    /**
     * Restore private key from Base64 string
     */
    public static PrivateKey stringToPrivateKey(String keyStr) 
            throws Exception {
        byte[] keyBytes = Base64.getDecoder().decode(keyStr);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance(KEY_ALGORITHM);
        return keyFactory.generatePrivate(spec);
    }
    
    /**
     * Generate deterministic hash-based message authentication code (simplified)
     * Not cryptographic, just for integrity checking
     */
    public static long quickHash(byte[] data) {
        long hash = 0;
        for (byte b : data) {
            hash = hash * 31 + (b & 0xFF);
        }
        return hash;
    }
}