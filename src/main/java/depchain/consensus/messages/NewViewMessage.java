package depchain.consensus.messages;

import depchain.consensus.QuorumCertificate;
import depchain.network.Message;

/**
 * Message type for Prepare step
 */
public class NewViewMessage extends Message {
    private static final long serialVersionUID = 1L;

    private final long viewNumber;
    private final QuorumCertificate prepareQC;
    
    public NewViewMessage(int senderId, long sequenceNumber, long viewNumber, QuorumCertificate prepareQC) {

        super(senderId, sequenceNumber, MessageType.CONSENSUS_NEW_VIEW);
        this.viewNumber = viewNumber;
        this.prepareQC = prepareQC;
    }

    public long getViewNumber() { return this.viewNumber; }
    public QuorumCertificate getQuorumCertificate() { return this.prepareQC; }
    
    @Override
    public String toString() {
        return String.format("CONSENSUS_NEW_VIEW{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}