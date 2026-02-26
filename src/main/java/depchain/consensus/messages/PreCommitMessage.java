package depchain.consensus.messages;

/**
 * Message type for Prepare step
 */
public class PreCommitMessage extends ConsensusMessage {
    private static final long serialVersionUID = 1L;
    
    public PreCommitMessage(int senderId, long viewNumber) {
        super(senderId, viewNumber, MessageType.CONSENSUS_PRE_COMMIT);
    }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_PRE_COMMIT{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}