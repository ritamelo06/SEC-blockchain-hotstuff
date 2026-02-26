package depchain.consensus.messages;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;
import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class PrepareMessage extends ConsensusMessage {
    private static final long serialVersionUID = 1L;

    Block proposal;
    QuorumCertificate highQC;
    
    public PrepareMessage(int senderId, long viewNumber) {
        super(senderId, viewNumber, MessageType.CONSENSUS_PREPARE);
    }

    @Override
    public String toString() {
        return String.format("CONSENSUS_PREPARE{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}