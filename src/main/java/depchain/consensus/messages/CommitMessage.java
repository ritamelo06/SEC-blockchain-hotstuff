package depchain.consensus.messages;

import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class CommitMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    public CommitMessage(int senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.CONSENSUS_COMMIT);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_COMMIT{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}