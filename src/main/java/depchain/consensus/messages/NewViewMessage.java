package depchain.consensus.messages;

import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class NewViewMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    public NewViewMessage(int senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.CONSENSUS_NEW_VIEW);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_NEW_VIEW{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}