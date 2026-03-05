package depchain.consensus.messages;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import depchain.blockchain.Block;
import depchain.consensus.QuorumCertificate;
import depchain.threshsig.SigShare;

public class VoteMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;

    private SigShare sigShare;
    private Block block;

    public VoteMessage(String senderId, long viewNumber, MessageType type, //QuorumCertificate justify, 
        Block block) {
        super(senderId, viewNumber, type);
        //this.justify = justify;
        this.block = block;
    }

    // public QuorumCertificate getJustify() { return justify; }
    public byte[]            getBlockHash()  { return block.getHash(); }
    public Block             getBlock()  { return block; }
    public SigShare          getSigShare()   { return sigShare; }
    public void              setSigShare(SigShare s) { this.sigShare = s; }
    
    public byte[] createVoteDigest() {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(getBlockHash());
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
