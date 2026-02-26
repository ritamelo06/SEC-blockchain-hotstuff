package depchain.consensus.messages;

/**
 * Message type for Prepare step
 */
public class CommitMessage extends ConsensusMessage {
    private static final long serialVersionUID = 1L;
    
    public CommitMessage(int senderId, long viewNumber) {
        super(senderId, viewNumber, MessageType.CONSENSUS_COMMIT);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_COMMIT{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}