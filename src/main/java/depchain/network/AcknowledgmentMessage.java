package depchain.network;

/**
 * Special message type for acknowledgments
 */
public class AcknowledgmentMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    private final long ackedSequenceNumber;
    
    public AcknowledgmentMessage(String senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.ACKNOWLEDGMENT);
        this.ackedSequenceNumber = ackedSequenceNumber;
    }
    
    public long getAckedSequenceNumber() { return ackedSequenceNumber; }
    
    @Override
    public String toString() {
        return String.format("ACK{sender=%d, ackSeq=%d, msgSeq=%d}",
                getSenderId(), ackedSequenceNumber, getSequenceNumber());
    }
}