package depchain.consensus.messages;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class DecideMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;
   
    private final QuorumCertificate commitQC;

    public DecideMessage(String senderId, long viewNumber, QuorumCertificate commitQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_DECIDE);
        this.commitQC = commitQC;
    }
    
    public Block getBlock() { return commitQC.getBlock(); }
    public QuorumCertificate getCommitQC() { return commitQC; }

    @Override
    public String toString() {
        return String.format("CONSENSUS_DECIDE{sender=%s, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}