package depchain.consensus.messages;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import depchain.consensus.QuorumCertificate;
import threshsig.SigShare;

public class VoteMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;

    private QuorumCertificate justify;
    /** Partial (threshold) signature produced by this replica's KeyShare */
    private SigShare sigShare;
    byte[] blockHash;

    public VoteMessage(String senderId, long viewNumber, MessageType type, //QuorumCertificate justify, 
        byte[] blockHash) {
        super(senderId, viewNumber, type);
        //this.justify = justify;
        this.blockHash = blockHash != null ? blockHash.clone() : null;
    }

    public QuorumCertificate getJustify() { return justify; }
    public byte[]            getBlockHash()  { return blockHash; }
    public SigShare          getSigShare()   { return sigShare; }
    public void              setSigShare(SigShare s) { this.sigShare = s; }
    
    public byte[] createVoteDigest() {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(blockHash);
            digest.update(ByteBuffer.allocate(8).putLong(getViewNumber()).array());
            return digest.digest(); 
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    @Override
    public String toString() {
        return String.format("VoteMessage{type=%s, sender=%s, view=%d}",
                getType(), getSenderId(), getViewNumber());
    }
}
