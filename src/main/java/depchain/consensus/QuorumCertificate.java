package depchain.consensus;

import java.io.Serializable;

import depchain.blockchain.Block;
import depchain.network.Message.MessageType;
import depchain.threshsig.SigShare;

/**
 * A Quorum Certificate (QC) over a tuple (type, viewNumber, node) combines
 * a set of k threshold signature shares produced by (n − f) replicas.
 */
public class QuorumCertificate implements Serializable {

    private static final long serialVersionUID = 1L;

    private final MessageType type;
    private long viewNumber;
    private final Block block;
    private final SigShare[] sigShares;
    private final boolean isGenesisQC;

    public QuorumCertificate(MessageType type, long viewNumber, Block block,
                             SigShare[] sigShares, boolean isGenesisQC) {
        this.type      = type;
        this.viewNumber = viewNumber;
        this.block = block;
        this.sigShares  = sigShares;
        this.isGenesisQC = isGenesisQC;
    }

    public MessageType getType()       { return type; }
    public long        getViewNumber() { return viewNumber; }
    public Block       getBlock()      { return this.block; }
    public byte[]      getBlockHash()  { return block.getHash(); }
    public SigShare[]  getSigShares()  { return sigShares; }
    public int         getSignatureCount() { return sigShares.length; }
    public boolean     getIsGenesisQC() { return this.isGenesisQC; }
    
    public void        setViewNumber(long viewNumber) { this.viewNumber = viewNumber; }

    @Override
    public String toString() {
        return String.format("QC{type=%s, view=%d, sigShares=%d}",
                type, viewNumber, sigShares.length);
    }
}
