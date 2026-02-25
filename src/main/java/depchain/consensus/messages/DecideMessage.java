package depchain.consensus.messages;

import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class DecideMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    public DecideMessage(int senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.CONSENSUS_DECIDE);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_DECIDE{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}