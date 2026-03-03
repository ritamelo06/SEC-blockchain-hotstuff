package depchain.consensus;

import java.io.Serializable;
import java.util.Arrays;

import depchain.network.Message.MessageType;
import threshsig.SigShare;

/**
 * A Quorum Certificate (QC) over a tuple (type, viewNumber, node) combines
 * a set of k threshold signature shares produced by (n − f) replicas.
 * The combined threshold signature can be verified via SigShare.verify().
 */
public class QuorumCertificate implements Serializable {

    private static final long serialVersionUID = 1L;

    private final MessageType type;
    private final long viewNumber;
    private final byte[] blockHash;

    /**
     * The k partial SigShare objects collected from quorum members.
     * Call SigShare.verify(data, sigShares, k, l, n, e) to verify.
     */
    private final SigShare[] sigShares;

    public QuorumCertificate(MessageType type, long viewNumber, byte[] blockHash,
                             SigShare[] sigShares) {
        this.type      = type;
        this.viewNumber = viewNumber;
        this.blockHash  = blockHash != null ? blockHash.clone() : null;
        this.sigShares  = Arrays.copyOf(sigShares, sigShares.length);
    }

    public MessageType getType()       { return type; }
    public long        getViewNumber() { return viewNumber; }
    public byte[]      getBlockHash()  { return blockHash; }
    public SigShare[]  getSigShares()  { return Arrays.copyOf(sigShares, sigShares.length); }
    public int         getSignatureCount() { return sigShares.length; }

    @Override
    public String toString() {
        return String.format("QC{type=%s, view=%d, sigShares=%d}",
                type, viewNumber, sigShares.length);
    }
}
