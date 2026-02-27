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
    private static final int QUORUM_SIZE = 3; // TODO: review this, for now 2f+1 with f=1 
    
    private ProcessId currentLeader;
    private long currentView = 1;

    private Block curProposal;
    private final BlockingQueue<byte[]> pendingCommands = new LinkedBlockingQueue<>();

    private static final EnumSet<MessageType> CONSENSUS_TYPES = EnumSet.of(
        MessageType.CONSENSUS_NEW_VIEW,
        MessageType.CONSENSUS_PREPARE,
        MessageType.CONSENSUS_PRE_COMMIT,
        MessageType.CONSENSUS_COMMIT,
        MessageType.CONSENSUS_DECIDE,
        MessageType.CONSENSUS_VOTE_PREPARE,
        MessageType.CONSENSUS_VOTE_PRE_COMMIT,
        MessageType.CONSENSUS_VOTE_COMMIT
    );
    private final Map<MessageType, BlockingQueue<Message>> messageStore = new EnumMap<>(MessageType.class);

    private AuthenticatedPerfectLink link;
    private SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    private ScheduledExecutorService scheduler;
    private ScheduledFuture<?> viewTimer;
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

            for (MessageType t : CONSENSUS_TYPES) 
                messageStore.put(t, new LinkedBlockingQueue<>());   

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
            setLeaderForView(currentView);
            if (isLeader(systemConfig.getLocalProcess()))
                startLeader();
            else
                startReplica();

            this.currentView++;
            messageStore.values().forEach(BlockingQueue::clear);
        }
    }
        
    /**
     * Handle incoming messages based on current phase
     */
    private void handleMessage(Message msg, ProcessId sender) {
        switch (msg.getType()) {
            case CONSENSUS_NEW_VIEW:
                handleNewView((NewViewMessage) msg);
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
            case CONSENSUS_VOTE_PREPARE:
            case CONSENSUS_VOTE_PRE_COMMIT:
            case CONSENSUS_VOTE_COMMIT:
                handleVote((VoteMessage) msg);
                break;
            case CLIENT_REQUEST:
                pendingCommands.offer(((PayloadMessage) msg).getPayload());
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
        int f = 0; // TODO: This value needs to be obtained from systemConfig also!

        // PREPARE phase
        List<NewViewMessage> newViewMsgs = waitForMessages(MessageType.CONSENSUS_NEW_VIEW, n - f);
        QuorumCertificate highQC = getHighQC(newViewMsgs);
        byte[] command;
        try {
            command = pendingCommands.take();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        curProposal = createLeaf(highQC.getNode(), command);
        PrepareMessage prepareMessage = new PrepareMessage(systemConfig.getLocalProcess().getId(), currentView, curProposal, highQC);
        broadcast(prepareMessage);

        // PRE-COMMIT phase
        List<VoteMessage> prepareVotes = waitForMessages(MessageType.CONSENSUS_VOTE_PREPARE, n - f);
        QuorumCertificate prepareQC = createQC(prepareVotes);
        PreCommitMessage preCommitMessage = new PreCommitMessage(systemConfig.getLocalProcess().getId(), currentView, prepareQC);
        broadcast(preCommitMessage);
        
        // COMMIT phase
        List<VoteMessage> preCommitVotes = waitForMessages(MessageType.CONSENSUS_VOTE_PRE_COMMIT, n - f);
        QuorumCertificate preCommitQC = createQC(preCommitVotes);
        CommitMessage commitMessage = new CommitMessage(systemConfig.getLocalProcess().getId(), currentView, preCommitQC);
        broadcast(commitMessage);

        // DECIDE phase
        List<VoteMessage> commitVotes = waitForMessages(MessageType.CONSENSUS_VOTE_COMMIT, n - f);
        QuorumCertificate commitQC = createQC(commitVotes);
        DecideMessage decideMessage = new DecideMessage(systemConfig.getLocalProcess().getId(), currentView, commitQC);
        broadcast(decideMessage);
    }

    private <T extends Message> List<T> waitForMessages(MessageType type, int required) {
        List<T> messages = new ArrayList<>();
        BlockingQueue<Message> queue = messageStore.get(type);

        for (int i = 0; i < required; i++) {
            try {
                Message msg = queue.take(); // waits until a message is available
                messages.add((T) msg);
            } 
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return messages;
    }
    
    private QuorumCertificate getHighQC(List<NewViewMessage> messages) {
        NewViewMessage best = messages.get(0);
        for (NewViewMessage msg : messages)
            if (msg.getQuorumCertificate().getViewNumber() > best.getQuorumCertificate().getViewNumber())
                best = msg;
        return best.getQuorumCertificate();
    }

    private Block createLeaf(Block parent, byte[] command) {
        byte[] parentHash = (parent != null) ? parent.getHash() : null;
        return new Block(parentHash, command, currentView);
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
    
    private void handleNewView(NewViewMessage msg) {
        // Only store matchingMsg(m, new-view, curView − 1)
        if (msg.getViewNumber() == currentView - 1)
            messageStore.get(MessageType.CONSENSUS_NEW_VIEW).offer(msg);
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
        // TODO: verify sender is leader, verify safeNode condition
        messageStore.get(MessageType.CONSENSUS_PREPARE).offer(msg);
    }

    private void handleVote(VoteMessage vote) {
        // TODO: verify partialSig before enqueuing

        if (vote.getViewNumber() == currentView)
            messageStore.get(vote.getType()).offer(vote);
    }
    
    private void handlePreCommit(PreCommitMessage msg, ProcessId sender) {
        // TODO: verify sender is leader
        messageStore.get(MessageType.CONSENSUS_PRE_COMMIT).offer(msg);
    }

    private void handleCommit(CommitMessage msg, ProcessId sender) {
        // TODO: verify sender is leader
        messageStore.get(MessageType.CONSENSUS_COMMIT).offer(msg);
    }

    private void handleDecide(DecideMessage msg, ProcessId sender) {
        // Verify QC
        // Execute block (for Step 6)
        // Move to next view
    }
    
    private QuorumCertificate createQC(List<VoteMessage> votes) {
        // All votes agree on these three fields — take from the first
        VoteMessage first = votes.get(0);
        MessageType type = first.getType();
        long viewNumber = first.getViewNumber();
        Block node = first.getNode();

        Map<Integer, byte[]> signatures = new HashMap<>();
        for (VoteMessage v : votes)
            signatures.put(v.getSenderId(), v.getPartialSig());

        return new QuorumCertificate(type, viewNumber, node, signatures);
    }
    
    /**
     * Verify QC is valid
     */
    private boolean verifyQC(QuorumCertificate qc) {
        // Check view number
        // Verify threshold signature
        // Ensure enough replicas signed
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