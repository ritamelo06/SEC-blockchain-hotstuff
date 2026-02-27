package depchain.consensus;

import depchain.consensus.messages.*;
import depchain.blockchain.*;
import depchain.crypto.diffiehellman.*;
import depchain.config.SystemConfig;
import depchain.network.*;
import depchain.network.Message.MessageType;
import depchain.crypto.*;

import java.io.*;
import java.util.*;
import java.security.*;
import java.util.concurrent.*;
import java.util.logging.*;

public class HotStuffReplica {
    
    private static final Logger LOGGER = Logger.getLogger(HotStuffReplica.class.getName());

    private static final int VIEW_TIMEOUT_MS = 5000;
    private static final int QUORUM_SIZE = 3; // 2f+1 with f=1
    
    private ProcessId currentLeader;
    
    private long currentView = 1;
    // private Block currentBlock;
    // private QuorumCertificate highestQC;
    // private Map<Integer, Block> pendingBlocks;
    
    // private enum Phase { NEW_VIEW, PREPARE, PRE_COMMIT, COMMIT, DECIDE }
    // private Phase currentPhase;
    private Map<Integer, Vote> receivedVotes; // view -> votes
    
    private AuthenticatedPerfectLink link;
    private SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    private ScheduledExecutorService scheduler;
    private ScheduledFuture<?> viewTimer;
    private final List<NewViewMessage> newViewMessagesBuffer = new ArrayList<>();
    private BlockchainService blockchain; // For Step 6
    
    public HotStuffReplica(int replicaId) {

        this.messageHandler = new MessageHandler() {
            @Override
            public void onMessage(Message message, ProcessId sender) {
                handleMessage(message, sender);
            }
            
            @Override
            public void onSendFailure(Message message, ProcessId destination, String reason) {
                System.err.println("Failed to send to " + destination + ": " + reason);
                handleSendFailure(message, destination, reason);
            }
            
            @Override
            public void onPeerSuspected(int peerId, long lastSeen) {
                System.out.println("Peer " + peerId + " suspected faulty");
                handlePeerSuspected(peerId, lastSeen);
            }
        };

        try {
            this.systemConfig = new SystemConfig(replicaId);

            this.link = new AuthenticatedPerfectLink(systemConfig, this.messageHandler);
                
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to initialize AuthenticatedPerfectLink from HotStuffReplica");
        }
        // Start message processing
        // Start view timer
    }

    public static void main(String[] args) {

        HotStuffReplica hotStuffReplica = new HotStuffReplica(Integer.parseInt(args[0]));
        hotStuffReplica.start();
    }

    private void start() {
        // Use Diffie-Hellman to establish shared keys with peers
        link.diffieHellman();

        // for curView ← 1, 2, 3, . . . do
        while (true) {
            setLeaderForView(currentView); // TODO: review to ensure this is correct!
            if (isLeader(systemConfig.getLocalProcess())) {
                startLeader();
            }
            else
                startReplica();

            this.currentView++;
        }
    }
        
    /**
     * Handle incoming messages based on current phase
     */
    private void handleMessage(Message msg, ProcessId sender) {
        switch (msg.getType()) {
            case CONSENSUS_NEW_VIEW:
                handleNewView((NewViewMessage) msg, sender);
                break;
            case CONSENSUS_PREPARE:
                handlePrepare((PrepareMessage) msg, sender);
                break;
            case CONSENSUS_PRE_COMMIT:
                handlePreCommit((PreCommitMessage) msg, sender);
                break;
            case CONSENSUS_COMMIT:
                handleCommit((CommitMessage) msg, sender);
                break;
            case CONSENSUS_DECIDE:
                handleDecide((DecideMessage) msg, sender);
                break;
            default:
                break;
        }
    }
    
    /**
     * get leader for a view: view % number of peers
     */ 
    private void setLeaderForView(long view) {
        currentLeader = this.systemConfig.getPeers().get((int)view % this.systemConfig.getPeers().size());
    }
    
    private void startLeader() {
        int n = systemConfig.getPeers().size();
        int f = 0; // TODO: This value needs to be otained from systemConfig also!

        // wait for (n − f) new-view messages: M ← {m | matchingMsg(m, new-view, curView − 1)}
        waitNewViewMessages(n-f);

        // select highQC and extend new proposal
        QuorumCertificate highQC = getHighQC();
        createLeaf(highQC);

        // create and send prepare message to replicas
        PrepareMessage prepareMessage = new PrepareMessage(systemConfig.getLocalProcess().getId(), currentView);
        broadcast(prepareMessage);

        // wait for prepare votes from replicas
        waitMessages(MessageType.CONSENSUS_PREPARE);

        // combines received votes into prepareQC
        // ?

        // create and broadcast pre commit messages to replicas
        PreCommitMessage preCommitMessage = new PreCommitMessage(systemConfig.getLocalProcess().getId(), currentView);
        broadcast(preCommitMessage);
        
        // wait for pre commit votes from replicas
        waitMessages(MessageType.CONSENSUS_PRE_COMMIT);

        // combines received votes into precommitQC
        // ?

        // create and broadcast commit messages to replicas
        CommitMessage commitMessage = new CommitMessage(systemConfig.getLocalProcess().getId(), currentView);
        broadcast(commitMessage);

        // wait for commit votes from replicas
        waitMessages(MessageType.CONSENSUS_COMMIT);

        // combines received votes into commitQC
        // ?

        // create and broadcast commit messages to replicas
        DecideMessage decideMessage = new DecideMessage(systemConfig.getLocalProcess().getId(), currentView);
        broadcast(decideMessage);

    }

    private void waitNewViewMessages(int required) {
        synchronized (newViewMessagesBuffer) {
            while (newViewMessagesBuffer.size() < required) {
                try {
                    newViewMessagesBuffer.wait();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private void createLeaf(QuorumCertificate highQC) {

    }

    private void startReplica() {

        // TODO start timeout counter !

        // send Msg(new-view, ⊥, prepareQC) to leader(curView + 1)
        QuorumCertificate prepareQC = blockchain.getPrepareQC();
        NewViewMessage newViewMessage = new NewViewMessage(systemConfig.getLocalProcess().getId(), currentView-1, prepareQC);
        link.send(newViewMessage, currentLeader);

        // wait for prepare message from leader
        waitForMessageWithTimeout(MessageType.CONSENSUS_PREPARE);
        boolean vote = blockchain.safeNode();

        // send prepare vote to leader
        PrepareMessage prepareMessage = new PrepareMessage(systemConfig.getLocalProcess().getId(), currentView);
        link.send(prepareMessage, currentLeader);

        // wait for precommit message from leader
        waitForMessageWithTimeout(MessageType.CONSENSUS_PRE_COMMIT);

        // send precommit vote to leader
        PreCommitMessage precommitMessage = new PreCommitMessage(systemConfig.getLocalProcess().getId(), currentView);
        link.send(precommitMessage, currentLeader);

        // wait for commit message from leader
        waitForMessageWithTimeout(MessageType.CONSENSUS_COMMIT);

        // set lockedQC to precommitQC
        blockchain.setLockQC();

        // send commit vote to leader
        CommitMessage commitMessage = new CommitMessage(systemConfig.getLocalProcess().getId(), currentView);
        link.send(commitMessage, currentLeader);

        // wait for decide message from leader
        waitForMessageWithTimeout(MessageType.CONSENSUS_DECIDE);

        // send decide vote to leader
        DecideMessage decideMessage = new DecideMessage(systemConfig.getLocalProcess().getId(), currentView);
        link.send(decideMessage, currentLeader);

    }
    
    private void handleNewView(NewViewMessage msg, ProcessId sender) {
        synchronized (newViewMessagesBuffer) {
            newViewMessagesBuffer.add(msg);
            newViewMessagesBuffer.notifyAll();
        }
    }

    private void waitForMessageWithTimeout(MessageType type) {}
    
    // ==================== CONSENSUS PHASES ====================
    
    /**
     * PREPARE phase - Leader proposes block
     */
    private void proposeBlock() {
        // Create new block with highest QC
        // Sign block
        // Broadcast PREPARE message
    }
    
    private void handlePrepare(PrepareMessage msg, ProcessId sender) {
        // Verify sender is leader
        // Verify block
        // Send PRE_COMMIT vote
    }
    
    /**
     * PRE_COMMIT phase - Replicas acknowledge prepare
     */
    private void handlePreCommit(PreCommitMessage msg, ProcessId sender) {
        // Collect votes
        // If quorum reached, form QC and send COMMIT
    }
    
    /**
     * COMMIT phase - Replicas acknowledge pre-commit
     */
    private void handleCommit(CommitMessage msg, ProcessId sender) {
        // Collect votes
        // If quorum reached, form QC and send DECIDE
    }
    
    /**
     * DECIDE phase - Final decision
     */
    private void handleDecide(DecideMessage msg, ProcessId sender) {
        // Verify QC
        // Execute block (for Step 6)
        // Move to next view
    }
    
    // ==================== QUORUM CERTIFICATE HANDLING ====================
    
    /**
     * Create a QC from collected signatures
     */
    private QuorumCertificate createQC(byte[] blockHash, Map<Integer, byte[]> signatures) {
        // Combine signatures into threshold signature
        // Return QC with view, blockHash, combined signature
    }
    
    /**
     * Verify QC is valid
     */
    private boolean verifyQC(QuorumCertificate qc) {
        // Check view number
        // Verify threshold signature
        // Ensure enough replicas signed
    }
    
    /**
     * Get highest QC from replicas for new view
     */
    private QuorumCertificate getHighQC() {
        
    }
    
    // ==================== VOTE COLLECTION ====================
    
    /**
     * Track votes for current phase
     */
    private class Vote {
        int view;
        byte[] blockHash;
        Map<Integer, byte[]> signatures;
        
        boolean hasQuorum() {
            return signatures.size() >= QUORUM_SIZE;
        }
    }
    
    /**
     * Add vote and check if quorum reached
     */
    private boolean addVote(int view, byte[] blockHash, int replicaId, byte[] signature) {
        // Store vote
        // Check if quorum reached
    }
    
    // ==================== TIMEOUT HANDLING ====================
    
    /**
     * Start view timer
     */
    private void startViewTimer() {
        if (viewTimer != null) {
            viewTimer.cancel(false);
        }
        viewTimer = scheduler.schedule(
            this::onViewTimeout,
            VIEW_TIMEOUT_MS,
            TimeUnit.MILLISECONDS
        );
    }
    
    /**
     * Handle view timeout
     */
    private void onViewTimeout() {
        // Increment view
        // Request new view
        // Start new view timer
    }
    
    // ==================== UTILITY METHODS ====================
    
    private boolean isLeader(ProcessId sender) {
        return sender.equals(currentLeader);
    }
    
    /**
     * Get next view number
     */
    private long getNextView() {
        return currentView + 1;
    }
    
    /**
     * Broadcast message to all replicas
     */
    private void broadcast(Message msg) {
        for (ProcessId replica : systemConfig.getPeers().values()) {
            if (replica.getId() != systemConfig.getLocalId()) {
                link.send(msg, replica);
            }
        }
    }
    
    // ==================== BLOCKCHAIN INTEGRATION (STEP 6) ====================
    
    /**
     * Register blockchain service (for Step 6)
     */
    public void registerBlockchain(BlockchainService blockchain) {
        this.blockchain = blockchain;
    }
    
    /**
     * Execute decided block (for Step 6)
     */
    private void executeBlock(Block block) {
        if (blockchain != null) {
            //blockchain.onDecide(block);
        }
    }
}