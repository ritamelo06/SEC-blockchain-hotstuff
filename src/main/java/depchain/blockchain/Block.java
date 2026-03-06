package depchain.blockchain;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import depchain.consensus.QuorumCertificate;

/**
 * A HotStuff tree node ("block").
 *
 * Each block extends a parent block and carries:
 *   - the client command (payload) being proposed
 *   - a reference to the parent block's hash
 *   - the view number in which it was proposed
 */
public class Block implements Serializable {

    private static final long serialVersionUID = 1L;

    private final byte[] parentHash;
    private byte[] command;
    private final String clientId;
    private final long viewNumber;
    private byte[] hash;
    private QuorumCertificate qc;

    public Block(byte[] parentHash, byte[] command, String clientId, long viewNumber) {
        this.parentHash = parentHash;
        this.command    = command;
        this.clientId   = clientId;
        this.viewNumber = viewNumber;
    }

    public byte[] getParentHash() { return parentHash; }
    public byte[] getCommand()    { return command; }
    public String getClientId()   { return clientId; }
    public long   getViewNumber() { return viewNumber; }
    public QuorumCertificate   getQC() { return qc; }

    public byte[] getHash() {
        if (hash != null) return hash;
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(baos);
            oos.writeLong(viewNumber);
            oos.writeObject(parentHash);
            oos.writeObject(command);
            oos.writeObject(clientId);
            oos.flush();
            hash = MessageDigest.getInstance("SHA-256").digest(baos.toByteArray());
        } catch (NoSuchAlgorithmException | IOException e) {
            throw new RuntimeException("Failed to hash block", e);
        }
        return hash;
    }

    public void setCommand(byte[] command) { this.command = command; }
}

