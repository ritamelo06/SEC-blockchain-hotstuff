package depchain.consensus.messages;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class PrepareMessage extends ConsensusMessage {
    private static final long serialVersionUID = 1L;

    private final Block proposal;
    private final QuorumCertificate highQC;
    
    public PrepareMessage(String senderId, long viewNumber, Block proposal, QuorumCertificate highQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_PREPARE);
        this.proposal = proposal;
        this.highQC = highQC;
    }

    public Block getProposal() { return proposal; }

    public QuorumCertificate getHighQC() { return highQC; }

    @Override
    public String toString() {
        return String.format("CONSENSUS_PREPARE{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}