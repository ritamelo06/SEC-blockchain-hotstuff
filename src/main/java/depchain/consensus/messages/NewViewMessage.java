package depchain.consensus.messages;

import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class NewViewMessage extends ConsensusMessage {
    private static final long serialVersionUID = 1L;

    private final QuorumCertificate prepareQC;
    
    public NewViewMessage(String senderId, long viewNumber, QuorumCertificate prepareQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_NEW_VIEW);
        this.prepareQC = prepareQC;
    }

    public QuorumCertificate getQuorumCertificate() { return this.prepareQC; }
    public void setSenderId(String senderId) { super.setSenderId(senderId); }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_NEW_VIEW{sender=%s, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}