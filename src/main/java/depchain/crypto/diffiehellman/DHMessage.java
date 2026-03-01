package depchain.crypto.diffiehellman;

import depchain.crypto.CryptoUtils;
import depchain.network.Message;
import java.security.PublicKey;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.X509EncodedKeySpec;

public class DHMessage extends Message {
    
    private static final long serialVersionUID = 1L;

    public enum DHMessageType {
        HELLO,        // connect with peer (with ephemeral pubkey)
        PUBLIC_KEY,    // respond with public key 
        ACK_DH
    }
    
    private final DHMessageType dhType;
    private byte[] ephemeralPublicKeyBytes;
    private byte[] signature;

    private long ackedSequenceNumber;  // for ACK messages

    // HELLO and PUBLIC_KEY constructor
    public DHMessage(int senderId, DHMessageType type, PublicKey ephemeralPublicKey, PrivateKey signingKey)
        throws Exception {
            
        super(senderId, MessageType.DH_KEY_EXCHANGE);
        this.dhType = type;
        this.ephemeralPublicKeyBytes = ephemeralPublicKey.getEncoded();

        byte[] dataToSign = concat(senderId, ephemeralPublicKeyBytes);
        
        this.signature = CryptoUtils.sign(dataToSign, signingKey);
    }
    
    // ACK constructor 
    public DHMessage(int senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.ACKNOWLEDGMENT);
        this.ackedSequenceNumber = ackedSequenceNumber;
        this.dhType = DHMessageType.ACK_DH;
    }
    
    public DHMessageType getDHType() { return dhType; }
    
    public PublicKey getPublicKey() throws Exception {  
        KeyFactory keyFactory = KeyFactory.getInstance("DH");
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(ephemeralPublicKeyBytes);
        return keyFactory.generatePublic(keySpec);
    }
    
    public byte[] getPublicKeyBytes() { return ephemeralPublicKeyBytes; }
    public long getAckedSequenceNumber() { return ackedSequenceNumber; }

    public boolean verifySignature(PublicKey senderPublicKey) throws Exception {
        byte[] dataToVerify = concat(getSenderId(), ephemeralPublicKeyBytes);
        return CryptoUtils.verify(dataToVerify, signature, senderPublicKey);
    }

    private byte[] concat(int senderId, byte[] publicKeyBytes) {
        byte[] idBytes = Integer.toString(senderId).getBytes();
        byte[] result = new byte[idBytes.length + publicKeyBytes.length];
        System.arraycopy(idBytes, 0, result, 0, idBytes.length);
        System.arraycopy(publicKeyBytes, 0, result, idBytes.length, publicKeyBytes.length);
        return result;
    }
}