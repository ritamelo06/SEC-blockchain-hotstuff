package depchain.consensus;

import java.io.Serializable;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import depchain.blockchain.Block;
import depchain.network.Message.MessageType;

/**
 * A Quorum Certicate (QC) over a tuple (type, viewNumber, node) is a data type that 
 * combines a collection of signatures for the same tuple signed by (n − f) replicas.
 * Given a QC qc, we use qc.type, qc.viewNumber, qc.node to refer to the matching fields of the original tuple.
 */
public class QuorumCertificate implements Serializable {

    private static final long serialVersionUID = 1L;

    private final MessageType type;
    private final long viewNumber;
    private final Block node;

    /**
     * Key   = replica ID
     * Value = that replica's signature over (type, viewNumber, node hash)
     */
    private final Map<Integer, byte[]> signatures;

    public QuorumCertificate(MessageType type, long viewNumber, Block node,
                             Map<Integer, byte[]> signatures) {
        this.type       = type;
        this.viewNumber = viewNumber;
        this.node       = node;
        this.signatures = new HashMap<>(signatures);
    }

    public MessageType getType()       { return type; }
    public long        getViewNumber() { return viewNumber; }
    public Block       getNode()       { return node; }

    public Map<Integer, byte[]> getSignatures() {
        return Collections.unmodifiableMap(signatures);
    }

    public int getSignatureCount() {
        return signatures.size();
    }

    @Override
    public String toString() {
        return String.format("QC{type=%s, view=%d, sigCount=%d}",
                type, viewNumber, signatures.size());
    }
}

