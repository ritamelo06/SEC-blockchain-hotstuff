package depchain.crypto.diffiehellman;

import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Logger;

/**
 * Manages the Diffie-Hellman state for communication with a single peer
 * each peer pair has a DHState
*/
public class DHState {

    private static final Logger LOGGER = Logger.getLogger(DHManager.class.getName());
    private static final String DH_ALGORITHM = "DH"; 
    private static final String KEY_ALGORITHM = "AES"; // algorithm for the resulting symmetric key
    private static final int KEY_SIZE_BITS = 256; 

    private final String peerId;
    private KeyPair ephemeralKeyPair;
    private byte[] peerPublicKeyEncoded;
    private SecretKey sharedSecret;
    private final AtomicBoolean isComplete = new AtomicBoolean(false);
    private long startTime;

    public DHState(String peerId) throws NoSuchAlgorithmException {
        this.peerId = peerId;
        // generate ephemeral DH key pair
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(DH_ALGORITHM);
        keyPairGenerator.initialize(2048); // key size
        this.ephemeralKeyPair = keyPairGenerator.generateKeyPair();
        this.startTime = System.currentTimeMillis();
    }

    public String getPeerId() {
        return peerId;
    }

    public PublicKey getEphemeralPublicKey() {
        return ephemeralKeyPair.getPublic();
    }

    public byte[] getEphemeralPublicKeyEncoded() {
        return ephemeralKeyPair.getPublic().getEncoded();
    }

    public synchronized void setPeerPublicKey(byte[] peerPublicKeyEncoded) {
        // check if exchange is already complete
        if (isComplete()) { 
            return; 
        }        
        this.peerPublicKeyEncoded = peerPublicKeyEncoded;
    }

    public boolean hasPeerPublicKey() {
        return peerPublicKeyEncoded != null;
    }

    /**
     * Computes the shared secret from the peer's public key
     */
    public synchronized SecretKey computeSharedSecret() throws Exception {
        if (sharedSecret != null) {
            return sharedSecret;
        }
        if (peerPublicKeyEncoded == null) {
            throw new IllegalStateException("Cannot compute shared secret without peer's public key.");
        }

        KeyFactory keyFactory = KeyFactory.getInstance(DH_ALGORITHM);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(peerPublicKeyEncoded);
        PublicKey peerPublicKey = keyFactory.generatePublic(keySpec);

        KeyAgreement keyAgreement = KeyAgreement.getInstance(DH_ALGORITHM);
        keyAgreement.init(ephemeralKeyPair.getPrivate());
        keyAgreement.doPhase(peerPublicKey, true);

        // Generate the shared secret as a byte array
        byte[] sharedSecretBytes = keyAgreement.generateSecret();
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] keyBytes = digest.digest(sharedSecretBytes);
        // Truncate or pad to desired key size (256 bits = 32 bytes)
        keyBytes = Arrays.copyOf(keyBytes, KEY_SIZE_BITS / 8);

        this.sharedSecret = new SecretKeySpec(keyBytes, KEY_ALGORITHM);
        this.isComplete.set(true);
        
        return this.sharedSecret;
    }

    public boolean isComplete() {
        return sharedSecret != null && isComplete.get();
    }

    public boolean hasTimedOut(long timeoutMs) {
        return !isComplete() && (System.currentTimeMillis() - startTime > timeoutMs);
    }

    public void reset() {
        // generate new ephemeral keys upon reset (to mantain PFS)
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(DH_ALGORITHM);
            keyPairGenerator.initialize(2048);
            this.ephemeralKeyPair = keyPairGenerator.generateKeyPair();
        } catch (Exception e) {
            LOGGER.warning("Failed to regenerate keypair: " + e.getMessage());
        }
        this.peerPublicKeyEncoded = null;
        this.sharedSecret = null;
        this.isComplete.set(false);
        this.startTime = System.currentTimeMillis();
    }
}