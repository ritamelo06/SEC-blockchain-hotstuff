package depchain.network;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;

/**
 * Base class for all system messages.
 */
public abstract class Message implements Serializable {

    private static final long serialVersionUID = 1L;
    
    private String senderId;
    private long sequenceNumber;
    private final long timestamp;
    private final MessageType type;
    
    public enum MessageType {
        CONSENSUS_PREPARE,
        CONSENSUS_PRE_COMMIT,
        CONSENSUS_COMMIT,
        CONSENSUS_DECIDE,
        CONSENSUS_NEW_VIEW,
        CONSENSUS_VOTE_PREPARE,
        CONSENSUS_VOTE_PRE_COMMIT,
        CONSENSUS_VOTE_COMMIT,
        HEARTBEAT,
        ACKNOWLEDGMENT,
        CLIENT_REQUEST,
        CLIENT_REPLY,
        DH_KEY_EXCHANGE
    }
    
    public Message(String senderId, long sequenceNumber, MessageType type) {
        this.senderId = senderId;
        this.sequenceNumber = sequenceNumber;
        this.timestamp = System.currentTimeMillis();
        this.type = type;
    }

    public Message(String senderId, MessageType type) {
        this.senderId = senderId;
        this.timestamp = System.currentTimeMillis();
        this.type = type;
    }
    
    public String getSenderId() { return senderId; }
    public long getSequenceNumber() { return sequenceNumber; }
    public void setSequenceNumber(long sequenceNumber) { this.sequenceNumber = sequenceNumber; }
    public long getTimestamp() { return timestamp; }
    public MessageType getType() { return type; }
    public void setSenderId(String senderId) { this.senderId = senderId; }
    
    /**
     * Serialize message to byte array for network transmission
     */
    public byte[] serialize() throws IOException {
        try (ByteArrayOutputStream baos = new ByteArrayOutputStream();
             ObjectOutputStream oos = new ObjectOutputStream(baos)) {
            oos.writeObject(this);
            oos.flush();
            return baos.toByteArray();
        }
    }
    
    /**
     * Deserialize message from byte array
     */
    public static Message deserialize(byte[] data) throws IOException, ClassNotFoundException {
        try (ByteArrayInputStream bais = new ByteArrayInputStream(data);
             ObjectInputStream ois = new ObjectInputStream(bais)) {
            return (Message) ois.readObject();
        }
    }
    
    @Override
    public String toString() {
        return String.format("Message{type=%s, sender=%s, seq=%d, time=%d}",
                type, senderId, sequenceNumber, timestamp);
    }
}
