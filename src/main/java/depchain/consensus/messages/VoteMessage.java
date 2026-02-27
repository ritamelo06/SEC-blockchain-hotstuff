package depchain.consensus.messages;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;

public class VoteMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;

    private final Block node;
    private final QuorumCertificate justify;
    private final byte[] partialSig;

    public VoteMessage(int senderId, long viewNumber, MessageType type,
                       Block node, QuorumCertificate justify, byte[] partialSig) {
        super(senderId, viewNumber, type);
        this.node = node;
        this.justify = justify;
        this.partialSig = partialSig;
    }

    public Block             getNode()       { return node; }
    public QuorumCertificate getJustify()    { return justify; }
    public byte[]            getPartialSig() { return partialSig; }

    @Override
    public String toString() {
        return String.format("VoteMessage{type=%s, sender=%d, view=%d}",
                getType(), getSenderId(), getViewNumber());
    }
}
