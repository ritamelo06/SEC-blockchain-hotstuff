package depchain.consensus.messages;

import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class PreCommitMessage extends Message {
    private static final long serialVersionUID = 1L;
    
    public PreCommitMessage(int senderId, long sequenceNumber, long ackedSequenceNumber) {
        super(senderId, sequenceNumber, MessageType.CONSENSUS_PRE_COMMIT);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_PRE_COMMIT{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}