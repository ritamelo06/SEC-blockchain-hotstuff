package depchain.crypto.diffiehellman;

import depchain.network.Message;
import depchain.crypto.CryptoUtils;
import java.io.*;
import java.math.BigInteger;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.security.KeyFactory;

public class DHMessage extends Message {
    
    private static final long serialVersionUID = 1L;

    public enum DHMessageType {
        HELLO,        // connect with peer
        PUBLIC_KEY,   // send public key
        READY         // DH done
    }
    
    private final DHMessageType dhType;
    private final byte[] publicKeyBytes; 

    // HELLO / READY
    public DHMessage(int senderId, DHMessageType type) {
        super(senderId, MessageType.DH_KEY_EXCHANGE);
        this.dhType = type;
        this.publicKeyBytes = null;
    }

    // PUBLIC_KEY
    public DHMessage(int senderId, DHMessageType type, PublicKey publicKey) {
        super(senderId, MessageType.DH_KEY_EXCHANGE);
        this.dhType = type;
        this.publicKeyBytes = publicKey.getEncoded();
    }

    public DHMessageType getDHType() { return dhType; }    
    public byte[] getPublicKeyBytes() { return publicKeyBytes; }
}