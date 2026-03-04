package depchain.crypto;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;


/**
 * Utility class for all cryptographic operations.
 * Uses Java's built-in cryptographic providers.
 */
public class CryptoUtils {
    private static final Logger LOGGER = Logger.getLogger(CryptoUtils.class.getName());

    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final String KEY_ALGORITHM = "RSA";
    private static final String HASH_ALGORITHM = "SHA-256";
    private static final int KEY_SIZE = 2048;
    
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
    public static byte[] sign(byte[] data, PrivateKey privateKey) {
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initSign(privateKey);
            signature.update(data);
            return signature.sign();
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e) {
            LOGGER.log(Level.SEVERE, "Cryptographic failure during signing", e);
            return null; 
        }
    }
    
    /**
     * Verify signature with public key
     */
    public static boolean verify(byte[] data, byte[] signatureBytes, PublicKey publicKey) {
        try {
            Signature signature = Signature.getInstance(SIGNATURE_ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(data);
            return signature.verify(signatureBytes);
        } catch (NoSuchAlgorithmException | InvalidKeyException | SignatureException e) {
            // Log the actual cause and correct the action description
            LOGGER.log(Level.SEVERE, "Security exception during signature verification", e);
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Unexpected error during verification", e);
        }
        return false;
    }
    /**
     * Verify HMAC with symmetric key
     */
    public static boolean verify(byte[] data, SecretKey symmetricKey, byte[] hmac) 
            throws SignatureException, InvalidKeyException, NoSuchAlgorithmException {
        byte[] newHmac = generateHmac(data, symmetricKey);
        return MessageDigest.isEqual(newHmac, hmac);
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

    private static byte[] readFile(String path) throws Exception {
        String keyContent = new String(Files.readAllBytes(Paths.get(path)));

        // 1. Strip the headers and footers
        String privateKeyPEM = keyContent
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", ""); // Remove newlines and spaces

        // 2. Decode Base64 to get the binary DER
        return Base64.getDecoder().decode(privateKeyPEM);
    }

    /**
     * Loads an AES secret key from a raw binary file.
     */
    public static SecretKey readAesSecretKey(String secretKeyPath) throws Exception {
        byte[] encoded = readFile(secretKeyPath);
        return new SecretKeySpec(encoded, "AES");
    }

    /**
     * Loads an RSA public key encoded in X.509 format.
     */
    public static PublicKey readRsaPublicKey(String publicKeyPath) throws Exception {
        StringBuilder sb = new StringBuilder();
        List<String> lines = Files.readAllLines(Paths.get(publicKeyPath));

        for (String line : lines) {
            // Skip lines that look like headers or footers
            if (line.contains("BEGIN") || line.contains("END")) {
                continue;
            }
            sb.append(line);
        }

        // Clean up any remaining whitespace/newlines
        String publicKeyPEM = sb.toString().replaceAll("\\s", "");

        byte[] encoded = Base64.getDecoder().decode(publicKeyPEM);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(encoded);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePublic(keySpec);
    }


    /**
     * Loads an RSA private key encoded in PKCS#8 format.
     */
    public static PrivateKey readRsaPrivateKey(String privateKeyPath) throws Exception {
        StringBuilder sb = new StringBuilder();
        List<String> lines = Files.readAllLines(Paths.get(privateKeyPath));

        for (String line : lines) {
            // Skip lines that look like headers or footers
            if (line.contains("BEGIN") || line.contains("END")) {
                continue;
            }
            sb.append(line);
        }

        // Clean up any remaining whitespace/newlines
        String privateKeyPEM = sb.toString().replaceAll("\\s", "");

        byte[] encoded = Base64.getDecoder().decode(privateKeyPEM);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(encoded);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(keySpec);
    }

    public static byte[] generateHmac(byte[] message, SecretKey key) 
        throws NoSuchAlgorithmException, InvalidKeyException {
        
        // Get an HMAC instance (you can choose different algorithms)
        Mac mac = Mac.getInstance("HmacSHA256");
        
        // Initialize with the secret key
        mac.init(key);
        
        // Generate the HMAC
        return mac.doFinal(message);
    }
}