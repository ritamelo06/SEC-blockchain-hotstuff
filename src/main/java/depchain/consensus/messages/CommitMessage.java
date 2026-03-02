package depchain.consensus.messages;

import depchain.consensus.QuorumCertificate;

/**
 * Message type for Prepare step
 */
public class CommitMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;
    
    private byte[] blockHash;
    private final QuorumCertificate preCommitQC;

    public CommitMessage(String senderId, long viewNumber, QuorumCertificate preCommitQC) {
        super(senderId, viewNumber, MessageType.CONSENSUS_COMMIT);
        this.preCommitQC = preCommitQC;
    }
    
    public byte[] getBlockHash() { return blockHash; }
    public QuorumCertificate getPreCommitQC() { return preCommitQC; }

    @Override
    public String toString() {
        return String.format("CONSENSUS_COMMIT{sender=%d, msgSeq=%d}",
                getSenderId(), getSequenceNumber());
    }
}