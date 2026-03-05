package depchain.consensus.messages;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class CommitMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;
    
    private final QuorumCertificate preCommitQC;

    public CommitMessage(String senderId, long viewNumber, QuorumCertificate preCommitQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_COMMIT);
        this.preCommitQC = preCommitQC;
    }
    
    public Block getBlock() { return preCommitQC.getBlock(); }
    public QuorumCertificate getPreCommitQC() { return preCommitQC; }

    @Override
    public String toString() {
        return String.format("CONSENSUS_COMMIT{sender=%s, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}