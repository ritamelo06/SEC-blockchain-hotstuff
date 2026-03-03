package depchain.network;

/**
 * Message class for messages with payloads
 */
public class PayloadMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    private final byte[] payload;
    
    public PayloadMessage(String senderId, long sequenceNumber, long ackedSequenceNumber, MessageType type, byte[] payload) {
        super(senderId, sequenceNumber, type);
        this.payload = payload;
    }
    
    public byte[] getPayload() { return payload; }
    
    @Override
    public String toString() {
        return String.format("PayloadMessage{sender=%s, payload=%d, msgSeq=%d}",
                getSenderId(), payload, getSequenceNumber());
    }
}