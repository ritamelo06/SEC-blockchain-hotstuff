package depchain.consensus.messages;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class PreCommitMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;

    private final QuorumCertificate prepareQC;

    public PreCommitMessage(String senderId, long viewNumber, QuorumCertificate prepareQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_PRE_COMMIT);
        this.prepareQC = prepareQC;
    }
    
    public Block getBlock() { return prepareQC.getBlock(); };
    public QuorumCertificate getPrepareQC() { return prepareQC; }

    @Override
    public String toString() {
        return String.format("CONSENSUS_PRE_COMMIT{sender=%s, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}