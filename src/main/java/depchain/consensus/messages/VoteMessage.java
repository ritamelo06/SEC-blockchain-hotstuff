package depchain.consensus.messages;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import depchain.consensus.QuorumCertificate;

public class VoteMessage extends ConsensusMessage {

    private static final long serialVersionUID = 1L;

    private QuorumCertificate justify;
    private byte[] partialSig;
    byte[] blockHash;

    public VoteMessage(String senderId, long viewNumber, MessageType type, //QuorumCertificate justify, 
        byte[] blockHash) {
        super(senderId, viewNumber, type);
        //this.justify = justify;
        this.blockHash = blockHash != null ? blockHash.clone() : null;
    }

    public QuorumCertificate getJustify() { return justify; }
    public byte[] getBlockHash() { return blockHash; }
    public byte[] getPartialSig() { return partialSig; }
    public void setPartialSig(byte[] partialSig) { this.partialSig = partialSig != null ? partialSig.clone() : null; }
    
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
        return String.format("VoteMessage{type=%s, sender=%d, view=%d}",
                getType(), getSenderId(), getViewNumber());
    }
}
