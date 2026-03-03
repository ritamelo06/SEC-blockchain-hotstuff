package depchain.consensus.messages;

import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class PreCommitMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;

    private byte[] blockHash;
    private final QuorumCertificate prepareQC;

    public PreCommitMessage(String senderId, long viewNumber, QuorumCertificate prepareQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_PRE_COMMIT);
        this.prepareQC = prepareQC;
    }
    
    public byte[] getBlockHash() { return blockHash; }
    public QuorumCertificate getPrepareQC() { return prepareQC; }

    @Override
    public String toString() {
        return String.format("CONSENSUS_PRE_COMMIT{sender=%s, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}