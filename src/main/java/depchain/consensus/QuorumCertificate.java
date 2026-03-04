package depchain.consensus;

import java.io.Serializable;

import depchain.network.Message.MessageType;
import depchain.threshsig.SigShare;

/**
 * A Quorum Certificate (QC) over a tuple (type, viewNumber, node) combines
 * a set of k threshold signature shares produced by (n − f) replicas.
 */
public class QuorumCertificate implements Serializable {

    private static final long serialVersionUID = 1L;

    private final MessageType type;
    private final long viewNumber;
    private final byte[] blockHash;
    private final SigShare[] sigShares;

    public QuorumCertificate(MessageType type, long viewNumber, byte[] blockHash,
                             SigShare[] sigShares) {
        this.type      = type;
        this.viewNumber = viewNumber;
        this.blockHash  = blockHash;
        this.sigShares  = sigShares;
    }

    public MessageType getType()       { return type; }
    public long        getViewNumber() { return viewNumber; }
    public byte[]      getBlockHash()  { return blockHash; }
    public SigShare[]  getSigShares()  { return sigShares; }
    public int         getSignatureCount() { return sigShares.length; }

    @Override
    public String toString() {
        return String.format("QC{type=%s, view=%d, sigShares=%d}",
                type, viewNumber, sigShares.length);
    }
}
