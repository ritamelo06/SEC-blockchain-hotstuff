package depchain.crypto.diffiehellman;

import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Manages the Diffie-Hellman state for communication with a single peer.
 * All mutable state is guarded by a single ReentrantLock so that reset()
 * and computeSharedSecret() / setPeerPublicKey() are mutually exclusive.
 */
public class DHState {

    private static final String DH_ALGORITHM = "DH";
    private static final String KEY_ALGORITHM = "AES";
    private static final int KEY_SIZE_BITS = 256;

    private final String peerId;

    // All fields below are guarded by 'lock'
    private final ReentrantLock lock = new ReentrantLock();
    private KeyPair ephemeralKeyPair;
    private byte[] peerPublicKeyEncoded;
    private SecretKey sharedSecret;
    private boolean complete;
    private long startTime;

    public DHState(String peerId) throws NoSuchAlgorithmException {
        this.peerId = peerId;
        this.ephemeralKeyPair = generateKeyPair();
        this.startTime = System.currentTimeMillis();
    }

    public String getPeerId() {
        return peerId;
    }

    public PublicKey getEphemeralPublicKey() {
        lock.lock();
        try {
            return ephemeralKeyPair.getPublic();
        } finally {
            lock.unlock();
        }
    }

    public byte[] getEphemeralPublicKeyEncoded() {
        lock.lock();
        try {
            return ephemeralKeyPair.getPublic().getEncoded();
        } finally {
            lock.unlock();
        }
    }

    public void setPeerPublicKey(byte[] peerPublicKeyEncoded) {
        lock.lock();
        try {
            if (complete) return; // already done, ignore
            this.peerPublicKeyEncoded = peerPublicKeyEncoded;
        } finally {
            lock.unlock();
        }
    }

    public boolean hasPeerPublicKey() {
        lock.lock();
        try {
            return peerPublicKeyEncoded != null;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Computes the shared secret from the peer's public key.
     * Returns null (instead of throwing) if the state was reset mid-computation.
     */
    public SecretKey computeSharedSecret() throws Exception {
        lock.lock();
        try {
            if (complete) {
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

            byte[] sharedSecretBytes = keyAgreement.generateSecret();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] keyBytes = Arrays.copyOf(digest.digest(sharedSecretBytes), KEY_SIZE_BITS / 8);

            this.sharedSecret = new SecretKeySpec(keyBytes, KEY_ALGORITHM);
            this.complete = true;
            return this.sharedSecret;
        } finally {
            lock.unlock();
        }
    }

    public boolean isComplete() {
        lock.lock();
        try {
            return complete;
        } finally {
            lock.unlock();
        }
    }

    public boolean hasTimedOut(long timeoutMs) {
        lock.lock();
        try {
            return !complete && (System.currentTimeMillis() - startTime > timeoutMs);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Atomically wipes all state and generates fresh ephemeral keys.
     * Any computeSharedSecret() call racing with this will either see
     * the old complete state (and return) or the new blank state (and fail
     * with IllegalStateException, which the caller handles by scheduling retry).
     */
    public void reset() {
        lock.lock();
        try {
            this.peerPublicKeyEncoded = null;
            this.sharedSecret = null;
            this.complete = false;
            this.startTime = System.currentTimeMillis();
            // Generate new ephemeral keys last so getEphemeralPublicKey() never
            // returns a key whose corresponding private key has been discarded.
            this.ephemeralKeyPair = generateKeyPair();
        } finally {
            lock.unlock();
        }
    }

    private static KeyPair generateKeyPair() throws RuntimeException {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(DH_ALGORITHM);
            kpg.initialize(2048);
            return kpg.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("DH not available", e);
        }
    }
}
