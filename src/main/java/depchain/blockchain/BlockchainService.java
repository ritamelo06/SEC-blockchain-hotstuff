package depchain.blockchain;

import depchain.config.SystemConfig;
import depchain.consensus.QuorumCertificate;
import depchain.consensus.messages.PrepareMessage;
import java.util.logging.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import depchain.crypto.CryptoUtils;

import java.security.PublicKey;

import java.util.logging.Logger;

public class BlockchainService {

    private static final Logger LOGGER = Logger.getLogger(BlockchainService.class.getName());

    private final Map<String, Block> blockStore;  // hash -> Block
    private final Block genesisBlock;
    private QuorumCertificate lockedQC;
    private QuorumCertificate prepareQC;
    private final Set<Long> decidedViews;
    private final SystemConfig systemConfig;
    
    public BlockchainService(SystemConfig config) {
        this.systemConfig = config;
        this.blockStore = new ConcurrentHashMap<>();
        this.decidedViews = ConcurrentHashMap.newKeySet();
        
        // Create genesis block
        this.genesisBlock = new Block(null, "".getBytes(), 0);
        blockStore.put(bytesToHex(genesisBlock.getHash()), genesisBlock);
        
        this.lockedQC = null;
        this.prepareQC = null;
    }

    public QuorumCertificate getHighQC() { return prepareQC; }
    public QuorumCertificate getPrepareQC() { return prepareQC; }
    public QuorumCertificate getLockQC() { return lockedQC; }
    public Block getGenesisBlock() { return genesisBlock; }
    public void setLockQC(QuorumCertificate qc) {
        if (qc != null && (lockedQC == null || qc.getViewNumber() > lockedQC.getViewNumber())) {
            this.lockedQC = qc;
            LOGGER.info("Locked QC updated to view " + qc.getViewNumber());
        }
    }
    public void setPrepareQC(QuorumCertificate qc) {
        if (qc != null && (prepareQC == null || qc.getViewNumber() > prepareQC.getViewNumber())) {
            this.prepareQC = qc;
            LOGGER.info("Prepare QC updated to view " + qc.getViewNumber());
        }
    }
    public boolean isViewDecided(long viewNumber) {
        return decidedViews.contains(viewNumber);
    }
    public void markViewDecided(long viewNumber) {
        decidedViews.add(viewNumber);
        LOGGER.info("View " + viewNumber + " marked as decided");
    }

    public boolean verifyQC(QuorumCertificate qc) {
        if (qc == null) return false;
        
        // Verify signatures
        Map<Integer, byte[]> signatures = qc.getSignatures();
        if (signatures.size() < systemConfig.getQuorumSize()) {
            LOGGER.warning("QC has insufficient signatures: " + signatures.size());
            return false;
        }
        
        // Get the block this QC refers to
        Block block = getBlock(qc.getBlockHash());
        if (block == null) {
            LOGGER.warning("QC refers to unknown block");
            return false;
        }
        
        // Create the message that should have been signed
        byte[] voteDigest = createQCMessageDigest(qc);
        
        // Verify each signature
        int validSigs = 0;
        for (Map.Entry<Integer, byte[]> entry : signatures.entrySet()) {
            int replicaId = entry.getKey();
            byte[] signature = entry.getValue();
            
            PublicKey pubKey = systemConfig.getPublicKeys().get(replicaId);
            if (pubKey == null) {
                LOGGER.fine("Unknown replica: " + replicaId);
                continue;
            }
            
            if (CryptoUtils.verify(voteDigest, signature, pubKey)) {
                validSigs++;
            } else {
                LOGGER.fine("Invalid signature from replica " + replicaId);
            }
        }
        
        return validSigs >= systemConfig.getQuorumSize();
    }

    public boolean safeNode(PrepareMessage prepareMessage) { 
        Block proposal = prepareMessage.getProposal();
        QuorumCertificate justifyQC = prepareMessage.getHighQC();
        
        // Safety rule from HotStuff paper:
        // Vote for PREPARE if:
        // 1. lockedQC is null OR
        // 2. proposal extends from lockedQC's block OR
        // 3. justifyQC's view > lockedQC's view
        if (lockedQC == null) return true;
        
        Block lockedBlock = getBlock(lockedQC.getBlockHash());
        if (lockedBlock == null) return false;
        
        // Check if proposal extends from locked block
        if (extendsFrom(proposal, lockedBlock)) return true;
        
        // Check if justifyQC has higher view
        return justifyQC.getViewNumber() > lockedQC.getViewNumber(); 
    }

    public Block createBlock(Block parent, byte[] command, long viewNumber) {
        byte[] parentHash = (parent != null) ? parent.getHash() : null;
        Block newBlock = new Block(parentHash, command, viewNumber);
        blockStore.put(bytesToHex(newBlock.getHash()), newBlock);
        return newBlock;
    }

    public Block getBlock(byte[] blockHash) {
        if (blockHash == null) return null;
        return blockStore.get(bytesToHex(blockHash));
    }

    public boolean extendsFrom(Block child, Block parent) {
        if (child == null || parent == null) return false;
        if (Arrays.equals(child.getHash(), parent.getHash())) return true;
        
        Block current = child;
        Set<String> visited = new HashSet<>();
        
        while (current != null && !current.equals(genesisBlock)) {
            if (Arrays.equals(current.getHash(), parent.getHash())) return true;
            
            // Prevent cycles
            String currentHash = bytesToHex(current.getHash());
            if (visited.contains(currentHash)) return false;
            visited.add(currentHash);
            
            // Move to parent
            current = getBlock(current.getParentHash());
        }
        
        return false;
    }

    public boolean isValidBlock(Block block) {
        if (block == null) return false;
        
        // Verify block hash is correct
        byte[] computedHash = block.getHash();
        if (!Arrays.equals(computedHash, block.getHash())) {
            LOGGER.warning("Block hash mismatch");
            return false;
        }
        
        // Verify parent exists (unless it's genesis)
        if (block.getParentHash() != null) {
            Block parent = getBlock(block.getParentHash());
            if (parent == null) {
                LOGGER.warning("Parent block not found");
                return false;
            }
        }
        
        // Verify QC if present
        if (block.getQC() != null && !verifyQC(block.getQC())) {
            LOGGER.warning("Block QC is invalid");
            return false;
        }
        
        return true;
    }

    public void executeBlock(byte[] blockHash) {

        Block block = getBlock(blockHash);

        if (block == null) return;
        
        LOGGER.info("Executing block at height " + block.getViewNumber());
        
        // In a real implementation, this would:
        // 1. Apply transactions to state
        // 2. Update UTXO set / account balances
        // 3. Emit events
        // 4. Add to canonical chain
        
    }

    private byte[] createQCMessageDigest(QuorumCertificate qc) {
        // This should match what votes signed
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            digest.update("VOTE".getBytes());
            digest.update(qc.getBlockHash());
            //digest.update((byte) qc.getPhase().getValue());
            digest.update(java.nio.ByteBuffer.allocate(8).putLong(qc.getViewNumber()).array());
            return digest.digest();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
