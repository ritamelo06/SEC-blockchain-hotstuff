package depchain.consensus.messages;

import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class PrepareMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    public PrepareMessage(int senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.CONSENSUS_PREPARE);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_PREPARE{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}