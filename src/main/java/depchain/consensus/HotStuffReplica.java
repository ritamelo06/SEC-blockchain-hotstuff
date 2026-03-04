package depchain.consensus;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

import depchain.blockchain.Block;
import depchain.blockchain.BlockchainService;
import depchain.config.SystemConfig;
import depchain.consensus.messages.CommitMessage;
import depchain.consensus.messages.DecideMessage;
import depchain.consensus.messages.NewViewMessage;
import depchain.consensus.messages.PreCommitMessage;
import depchain.consensus.messages.PrepareMessage;
import depchain.consensus.messages.VoteMessage;
import depchain.network.AuthenticatedPerfectLink;
import depchain.network.Message;
import depchain.network.Message.MessageType;
import depchain.network.MessageHandler;
import depchain.network.PayloadMessage;
import depchain.network.ProcessId;
import depchain.threshsig.SigShare;

public class HotStuffReplica {
    
    private static final Logger LOGGER = Logger.getLogger(HotStuffReplica.class.getName());

    private static final int VIEW_TIMEOUT_MS = 5000;
    
    private ProcessId currentLeader;
    private long currentView = 1;

    // hasVotedInPhase for PREPARE, PRE_COMMIT, COMMIT
    private boolean[] hasVotedInPhase = {false, false, false};

    private final BlockingQueue<byte[]> pendingCommands = new LinkedBlockingQueue<>();

    private static final EnumSet<MessageType> CONSENSUS_TYPES = EnumSet.of(
        MessageType.CONSENSUS_NEW_VIEW,
        MessageType.CONSENSUS_PREPARE,
        MessageType.CONSENSUS_PRE_COMMIT,
        MessageType.CONSENSUS_COMMIT,
        MessageType.CONSENSUS_DECIDE,
        MessageType.CONSENSUS_VOTE_PREPARE,
        MessageType.CONSENSUS_VOTE_PRE_COMMIT,
        MessageType.CONSENSUS_VOTE_COMMIT,
        MessageType.DH_KEY_EXCHANGE
    );
    // view number -> (MessageType -> queue of messages for that view)
    private final Map<Long, Map<MessageType, BlockingQueue<Message>>> viewMessageStore = new ConcurrentHashMap<>();
    
    private final Map<MessageType, BlockingQueue<Message>> messageStore = new EnumMap<>(MessageType.class);

    private AuthenticatedPerfectLink link;
    private SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    private BlockchainService blockchain; // For Step 6
    
    public HotStuffReplica(String replicaId) {

        this.messageHandler = new MessageHandler() {
            @Override
            public void onMessage(Message message, ProcessId sender) {
                handleMessage(message, sender);
            }
            
            @Override
            public void onSendFailure(Message message, ProcessId destination, String reason) {
                System.err.println("Failed to send to " + destination + ": " + reason);
                //handleSendFailure(message, destination, reason);
            }
            
            @Override
            public void onPeerSuspected(String peerId, long lastSeen) {
                System.out.println("Peer " + peerId + " suspected faulty");
                //handlePeerSuspected(peerId, lastSeen);
            }
        };

        try {
            this.systemConfig = new SystemConfig(replicaId);
            //this.blockchain = new BlockchainService(systemConfig);
            this.link = new AuthenticatedPerfectLink(systemConfig, this.messageHandler);

            for (MessageType t : CONSENSUS_TYPES) 
                messageStore.put(t, new LinkedBlockingQueue<>());   

        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to initialize HotStuffReplica");
        }
    }

    public static void main(String[] args) {

        HotStuffReplica hotStuffReplica = new HotStuffReplica(args[0]);
        hotStuffReplica.start();
    }


    private void start() {
        // Use Diffie-Hellman to establish shared keys with peers
        link.diffieHellmanReplica();

        // for curView ← 1, 2, 3, . . . do
        while (true) {
            setLeaderForView(currentView);

            if (isLeader(systemConfig.getLocalProcess()))
                startLeader();
            else
                startReplica();

            this.currentView = getNextView();
            // TODO  update message store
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
                handleVote((VoteMessage) msg, sender);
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
        int size = systemConfig.getPeers().size();
        int leaderId = (int) ((view - 1) % size) + 1;
        currentLeader = systemConfig.getPeers().get("P" + String.valueOf(leaderId));
    }
    
    private void startLeader() {
        // Leader sends newView message to itself, because it is part of the quorum (n-f)
        QuorumCertificate prepareQC = blockchain.getHighQC();
        NewViewMessage msg = new NewViewMessage(systemConfig.getLocalId(), currentView - 1, prepareQC);
        // TODO: update to new message storage
        messageStore.get(MessageType.CONSENSUS_NEW_VIEW).offer(msg);
        
        // PREPARE phase
        List<NewViewMessage> newViewMsgs = waitForMessages(MessageType.CONSENSUS_NEW_VIEW);
        if (newViewMsgs == null) {
            LOGGER.warning("Timeout waiting for NEW_VIEW, moving to next view");
            return;
        }
        QuorumCertificate highQC = getHighQC(newViewMsgs);
        byte[] command;
        try {
            command = pendingCommands.take();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        Block curProposal = createLeaf(highQC.getBlockHash(), command);
        PrepareMessage prepareMessage = new PrepareMessage(systemConfig.getLocalId(), currentView, curProposal, highQC);
        link.broadcast(prepareMessage);

        // PRE-COMMIT phase
        // leader (also) votes for the block he proposed
        VoteMessage voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView, 
            MessageType.CONSENSUS_VOTE_PREPARE, prepareMessage.getProposal().getHash());
        messageStore.get(MessageType.CONSENSUS_VOTE_PREPARE).offer(voteMessage);
        
        List<VoteMessage> prepareVotes = waitForMessages(MessageType.CONSENSUS_VOTE_PREPARE);
        if (prepareVotes == null) {
            LOGGER.warning("Timeout waiting for PREPARE, moving to next view");
            return;
        }
        prepareQC = createQC(prepareVotes);
        blockchain.setPrepareQC(prepareQC);
        PreCommitMessage preCommitMessage = new PreCommitMessage(systemConfig.getLocalId(), currentView, prepareQC);
        link.broadcast(preCommitMessage);
        
        // COMMIT phase

        // leader (also) votes for the block he proposed
        voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView, 
            MessageType.CONSENSUS_VOTE_PRE_COMMIT, preCommitMessage.getPrepareQC().getBlockHash());
        messageStore.get(MessageType.CONSENSUS_VOTE_PRE_COMMIT).offer(voteMessage);
        
        List<VoteMessage> preCommitVotes = waitForMessages(MessageType.CONSENSUS_VOTE_PRE_COMMIT);
        if (preCommitVotes == null) {
            LOGGER.warning("Timeout waiting for PRE_COMMIT, moving to next view");
            return;
        }
        QuorumCertificate preCommitQC = createQC(preCommitVotes);
        blockchain.setLockQC(preCommitQC);
        CommitMessage commitMessage = new CommitMessage(systemConfig.getLocalId(), currentView, preCommitQC);
        link.broadcast(commitMessage);

        // DECIDE phase

        // leader (also) votes for the block he proposed
        voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView, 
            MessageType.CONSENSUS_VOTE_COMMIT, commitMessage.getPreCommitQC().getBlockHash());
        messageStore.get(MessageType.CONSENSUS_VOTE_COMMIT).offer(voteMessage);

        List<VoteMessage> commitVotes = waitForMessages(MessageType.CONSENSUS_VOTE_COMMIT);
        if (commitVotes == null) {
            LOGGER.warning("Timeout waiting for COMMIT, moving to next view");
            return;
        }
        QuorumCertificate commitQC = createQC(commitVotes);
        DecideMessage decideMessage = new DecideMessage(systemConfig.getLocalId(), currentView, commitQC);
        link.broadcast(decideMessage);

        blockchain.executeBlock(commitQC.getBlockHash());
        blockchain.markViewDecided(currentView);
    }

    private <T extends Message> List<T> waitForMessages(MessageType type) {
        List<T> messages = new ArrayList<>();
        
        BlockingQueue<Message> queue = getQueue(currentView, type);  // get view/type-specific queue 
        long deadline = System.currentTimeMillis() + VIEW_TIMEOUT_MS;

        for (int i = 0; i < systemConfig.getQuorumSize(); i++) {
            try {
                long remainingTime = deadline - System.currentTimeMillis();
                if (remainingTime <= 0) {
                    LOGGER.warning("Timeout waiting for " + type + " messages, collected " + 
                                messages.size() + " out of " + systemConfig.getQuorumSize() + 
                                " required messages");
                    break;
                }
                
                Message msg = queue.poll(remainingTime, TimeUnit.MILLISECONDS);
                if (msg == null) {
                    LOGGER.warning("Timeout waiting for " + type + " messages, collected " + 
                                messages.size() + " out of " + systemConfig.getQuorumSize() + 
                                " required messages");
                    break;
                }
                
                messages.add((T) msg);
            } 
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                LOGGER.warning("Interrupted while waiting for " + type + " messages");
                break;
            }
        }
        
        if (messages.size() < systemConfig.getQuorumSize()) {
            LOGGER.warning("Failed to collect quorum of " + type + " messages. Moving to next view.");
            return null;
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

    private Block createLeaf(byte[] parentHash, byte[] command) {
        return new Block(parentHash, command, currentView);
    }

    private void startReplica() {

        LOGGER.info("Replica " + systemConfig.getLocalId() + " starting view " + currentView);

        // reset hasVotedInPhase
        Arrays.fill(hasVotedInPhase, false);

        // send Msg(new-view, ⊥, prepareQC) to leader(curView + 1)
        QuorumCertificate prepareQC = blockchain.getHighQC();
        NewViewMessage newViewMessage = new NewViewMessage(systemConfig.getLocalProcess().getId(), currentView - 1, prepareQC);
        link.send(newViewMessage, currentLeader);
        
        // wait for prepare message from leader
        PrepareMessage prepareMessage = (PrepareMessage)waitForMessage(MessageType.CONSENSUS_PREPARE);
        if (prepareMessage == null) {
            LOGGER.warning("Timeout waiting for PREPARE, moving to next view");
            return;
        }

        if (!blockchain.safeNode(prepareMessage)) {
            LOGGER.warning("Unsafe proposal received, ignoring");
            return;
        }

        // send prepare vote to leader
        sendVote(prepareMessage.getProposal().getHash(), MessageType.CONSENSUS_VOTE_PREPARE);

        // wait for precommit message from leader
        PreCommitMessage preCommitMessage = (PreCommitMessage)waitForMessage(MessageType.CONSENSUS_PRE_COMMIT);
        if (preCommitMessage == null) {
            LOGGER.warning("Timeout waiting for PRE_COMMIT, moving to next view");
            return;
        }

        if (!blockchain.verifyQC(preCommitMessage.getPrepareQC())) {
            LOGGER.warning("Invalid PRECOMMIT QC");
            return;
        }

        // set prepareQC
        blockchain.setPrepareQC(preCommitMessage.getPrepareQC());

        // send precommit vote to leader
        sendVote(preCommitMessage.getPrepareQC().getBlockHash(), MessageType.CONSENSUS_VOTE_PRE_COMMIT);

        // wait for commit message from leader
        CommitMessage commitMessage = (CommitMessage)waitForMessage(MessageType.CONSENSUS_COMMIT);
        if (commitMessage == null) {
            LOGGER.warning("Timeout waiting for COMMIT, moving to next view");
            return;
        }

        if (!blockchain.verifyQC(commitMessage.getPreCommitQC())) {
            LOGGER.warning("Invalid COMMIT QC");
            return;
        }

        blockchain.setLockQC(commitMessage.getPreCommitQC());

        // send commit vote to leader
        sendVote(commitMessage.getPreCommitQC().getBlockHash(), MessageType.CONSENSUS_VOTE_COMMIT);

        // wait for decide message from leader
        DecideMessage decideMessage = (DecideMessage)waitForMessage(MessageType.CONSENSUS_DECIDE);
        if (decideMessage == null) {
            LOGGER.warning("Timeout waiting for DECIDE, moving to next view");
            return;
        }

        if (blockchain.verifyQC(decideMessage.getCommitQC())) {
            blockchain.executeBlock(decideMessage.getCommitQC().getBlockHash());
            blockchain.markViewDecided(currentView);
        }
    }
    
    private Message waitForMessage(MessageType type) {
        BlockingQueue<Message> queue = getQueue(currentView, type);    // get view/type-specific view
        try {
            Message msg = queue.poll(VIEW_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            return (Message)msg;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private void sendVote(byte[] blockHash, MessageType type) {

        boolean hasVoted = false;
        switch (type) {
            case MessageType.CONSENSUS_VOTE_PREPARE:
                hasVoted = hasVotedInPhase[0];
                hasVotedInPhase[0] = true;
                break;
            case MessageType.CONSENSUS_VOTE_PRE_COMMIT:
                hasVoted = hasVotedInPhase[1];
                hasVotedInPhase[1] = true;
                break;
            case MessageType.CONSENSUS_VOTE_COMMIT:
                hasVoted = hasVotedInPhase[2];
                hasVotedInPhase[2] = true;
                break;
            default:
                break;
        }
        if (hasVoted) {
            LOGGER.warning("Already voted in this phase!");
            return;
        }
        
        VoteMessage voteMessage = new VoteMessage(
            systemConfig.getLocalId(),
            currentView,
            type,
            blockHash
        );
        
        // Produce a threshold partial signature over the vote digest
        byte[] digest = voteMessage.createVoteDigest();
        SigShare sigShare = systemConfig.getMyKeyShare().sign(digest);
        voteMessage.setSigShare(sigShare);
        
        link.send(voteMessage, currentLeader);
        LOGGER.info("Sent " + type + " vote for view " + currentView);
    }
    
    // TODO update message store!
    private void handleNewView(NewViewMessage msg) {
        // Only store matchingMsg(m, new-view, curView − 1)
        if (msg.getViewNumber() >= currentView - 1)
            
            messageStore.get(MessageType.CONSENSUS_NEW_VIEW).offer(msg);
    }

    private void handlePrepare(PrepareMessage msg, ProcessId sender) {
        // ignore prepare from previous views
        if (isLeader(sender) && msg.getViewNumber() >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_PREPARE).offer(msg);  // store in specific view/type queue
            // messageStore.get(MessageType.CONSENSUS_PREPARE).offer(msg);   remove
    }

    private void handleVote(VoteMessage vote, ProcessId sender) {
        // check view number and replica isn't voting twice
        if (vote.getViewNumber() >= currentView && peerSentMessage(sender, vote.getType()))
            getQueue(vote.getViewNumber(), vote.getType()).offer(vote);
            //messageStore.get(vote.getType()).offer(vote);   remove
    }
    
    private void handlePreCommit(PreCommitMessage msg, ProcessId sender) {
        if (isLeader(sender) && msg.getViewNumber() >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_PRE_COMMIT).offer(msg);
            // messageStore.get(MessageType.CONSENSUS_PRE_COMMIT).offer(msg);  remove
    }

    private void handleCommit(CommitMessage msg, ProcessId sender) {
        if (isLeader(sender) && msg.getViewNumber() >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_COMMIT).offer(msg);
            // messageStore.get(MessageType.CONSENSUS_COMMIT).offer(msg);
    }

    private void handleDecide(DecideMessage msg, ProcessId sender) {
        if (isLeader(sender) && msg.getViewNumber() >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_DECIDE).offer(msg);
            //messageStore.get(MessageType.CONSENSUS_DECIDE).offer(msg);
    }

    private boolean peerSentMessage(ProcessId peer, MessageType type) {
        for (Message message : messageStore.get(type)) {
            if (message.getSenderId() == peer.getId())
                return true;
        }
        return false;
    }

    private QuorumCertificate createQC(List<VoteMessage> votes) {
        // All votes agree on these fields — take from the first
        VoteMessage first = votes.get(0);
        MessageType type      = first.getType();
        long        viewNumber = first.getViewNumber();
        byte[]      blockHash  = first.getBlockHash();

        // Collect the partial SigShares into an array for the threshold scheme
        SigShare[] sigShares = new SigShare[votes.size()];
        for (int i = 0; i < votes.size(); i++)
            sigShares[i] = votes.get(i).getSigShare();

        return new QuorumCertificate(type, viewNumber, blockHash, sigShares);
    }
    
    // ==================== UTILITY METHODS ====================
    
    private boolean isLeader(ProcessId sender) {
        return sender.equals(currentLeader);
    }

    private long getNextView() {
        return currentView + 1;
    }

    // get a message queue for a specific view number and message type
    private BlockingQueue<Message> getQueue(long view, MessageType type) {
        return viewMessageStore
            .computeIfAbsent(view, v -> new EnumMap<>(MessageType.class))
            .computeIfAbsent(type, t -> new LinkedBlockingQueue<>());
    }
}