package depchain.network;

/**
 * Message class for messages with payloads
 */
public class PayloadMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    private final byte[] payload;
    
    public PayloadMessage(String senderId, byte[] payload) {
        super(senderId, MessageType.CLIENT_REQUEST);
        this.payload = payload;
    }

    public PayloadMessage(String senderId, byte[] payload, MessageType type) {
        super(senderId, type);
        this.payload = payload;
    }
    
    public byte[] getPayload() { return payload; }
    
    @Override
    public String toString() {
        return String.format("PayloadMessage{sender=%s, payload=%s, msgSeq=%d}",
                getSenderId(), new String(payload), getSequenceNumber());
    }
}