package depchain.consensus;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingDeque;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingDeque;
import java.util.concurrent.LinkedBlockingQueue;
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

public class FaultyHotStuffReplica {
    
    private static final Logger LOGGER = Logger.getLogger(FaultyHotStuffReplica.class.getName());

    private static final int VIEW_TIMEOUT_MS = 60000;
    
    private ProcessId currentLeader;
    private long currentView = 1;

    // hasVotedInPhase for PREPARE, PRE_COMMIT, COMMIT
    private boolean[] hasVotedInPhase = {false, false, false};

    private byte[] currentProposalHash = null;

    private final BlockingDeque<PayloadMessage> pendingCommands = new LinkedBlockingDeque<>();

    // view number -> (MessageType -> queue of messages for that view and type)
    private final Map<Long, Map<MessageType, BlockingQueue<Message>>> viewMessageStore = new ConcurrentHashMap<>();
    
    private AuthenticatedPerfectLink link;
    private SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    private BlockchainService blockchain;

    /**
     * Specify the type of Byzantine behavior for this replica:
     * 
     * "impersonate:<target_id>":  impersonate another peer when sending newView message to leader      
     * "higherQC":                 inflate the view number in the QC included in newView msg to leader  
     * "crash":                    crash and do not send newView message                                
     * "fakeReply":                confuse client by sending a fake executed command reply
     * "fakeProposal":             LEADER proposes a block with a command that clients never sent
     * "swapQC":                   LEADER sends a valid QC for a different block to swap what gets locked
     * "fakeClientRequest"         replica sends a fake CLIENT_REQUEST message to all peers
    */
   private static final String[] faultTypes = {"impersonate", "higherQC", "crash", "fakeProposal", "swapQC", "fakeReply", "fakeClientRequest"};
   private String byzantineType;
    private String targetPeerId;   // used for impersonation fault
    
    public FaultyHotStuffReplica(String replicaId, String faultArg) {

        this.messageHandler = new MessageHandler() {
            @Override
            public void onMessage(Message message, ProcessId sender) {
                handleMessage(message, sender);
            }
        };

        parseFaultArg(faultArg);
        try {
            this.systemConfig = new SystemConfig(replicaId);
            this.blockchain = new BlockchainService(systemConfig);
            this.link = new AuthenticatedPerfectLink(systemConfig, this.messageHandler);
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to initialize HotStuffReplica");
        }
    }

    private void parseFaultArg(String faultArg) {
        if (faultArg == null || faultArg.isEmpty() || Arrays.stream(faultTypes).noneMatch(faultArg::startsWith)) {
            System.err.println("Usage: FaultyHotStuffReplica <replica_id> <fault_type>");
            System.err.println("Replica ID is mandatory, format: Px where x is a number (e.g., P1, P2).");
            System.err.println("Fault type is mandatory. Possible fault types:");
            System.err.println("- impersonate:<target_id> : impersonate another peer when sending newView message to leader");
            System.err.println("- higherQC : inflate the view number in the QC included in newView msg to leader");
            System.err.println("- crash : crash and do not send newView message");
            System.err.println("- fakeProposal : leader proposes a block with a command that clients never sent");
            System.err.println("- swapQC : leader sends a valid QC for a different block to swap what gets locked");
            System.err.println("- fakeReply : confuse client by sending a fake executed command reply");
            System.err.println("- fakeClientRequest : replica sends a fake CLIENT_REQUEST message to all peers");
            System.exit(1);
        }
        int colonIndex = faultArg.indexOf(':');
        if (colonIndex != -1) {
            // impersonate:<target_id> fault
            this.byzantineType = faultArg.substring(0, colonIndex);
            this.targetPeerId = faultArg.substring(colonIndex + 1);
        } else {
            this.byzantineType = faultArg;
            this.targetPeerId = null;
        }
    }


    public static void main(String[] args) {
        if (args.length < 2) {
            System.err.println("Usage: FaultyHotStuffReplica <replica_id> <fault_type>");
            System.exit(1);
        }
        FaultyHotStuffReplica faultyHotStuffReplica = new FaultyHotStuffReplica(args[0], args[1]);
        faultyHotStuffReplica.start();
    }


    private void start() {
        // Use Diffie-Hellman to establish shared keys with peers
        link.diffieHellmanReplica();

        // FAULT: send fake client requests to all peers
        checkFakeClientRequestFault();

        // for curView ← 1, 2, 3, . . . do
        while (true) {
            setLeaderForView(currentView);

            if (isLeader(systemConfig.getLocalProcess()))
                startLeader();
            else
                startReplica();

            this.currentView = getNextView();
            cleanupOldViewsStore();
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
            case CONSENSUS_VOTE_PREPARE:
            case CONSENSUS_VOTE_PRE_COMMIT:
            case CONSENSUS_VOTE_COMMIT:
                handleVote((VoteMessage) msg, sender);
                break;
            case CLIENT_REQUEST:
                handleClientRequest((PayloadMessage) msg, sender);
                break;
            default:
                break;
        }
    }

    private void setLeaderForView(long view) {
        int size = systemConfig.getPeers().size();
        int leaderId = (int) ((view - 1) % size) + 1;
        currentLeader = systemConfig.getPeers().get("P" + String.valueOf(leaderId));
    }
    
    private ProcessId getLeaderForView(long view) {
        int size = systemConfig.getPeers().size();
        int leaderId = (int) ((view - 1) % size) + 1;
        return systemConfig.getPeers().get("P" + String.valueOf(leaderId));
    }

    private void startLeader() {
        Arrays.fill(hasVotedInPhase, false);
        currentProposalHash = null;

        QuorumCertificate prepareQC = blockchain.getHighQC();

        NewViewMessage msg = new NewViewMessage(systemConfig.getLocalId(), currentView - 1, prepareQC);
        // Leader sends newView message to itself directly
        getQueue(currentView - 1, MessageType.CONSENSUS_NEW_VIEW).offer(msg);
       
        // PREPARE phase
        List<NewViewMessage> newViewMsgs = waitForMessages(MessageType.CONSENSUS_NEW_VIEW, currentView - 1);
        QuorumCertificate highQC = getHighQC(newViewMsgs);
        PayloadMessage pendingMsg;
        try {
            pendingMsg = pendingCommands.take();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;
        }
        byte[] command = pendingMsg.getPayload();
        // FAULT: leader proposes a block with a command that clients never sent
        command = checkFakeProposalFault(command);

        String commandSenderId = pendingMsg.getSenderId();
        Block curProposal = createLeaf(highQC.getBlockHash(), command, commandSenderId);
        currentProposalHash = curProposal.getHash();
        PrepareMessage prepareMessage = new PrepareMessage(systemConfig.getLocalId(), currentView, curProposal, highQC);
        link.broadcast(prepareMessage);

        // Leader also votes directly
        VoteMessage voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView, 
            MessageType.CONSENSUS_VOTE_PREPARE, prepareMessage.getProposal());
        voteMessage.setSigShare(systemConfig.getMyKeyShare().sign(voteMessage.createVoteDigest()));
        getQueue(currentView, MessageType.CONSENSUS_VOTE_PREPARE).offer(voteMessage);
        
        // PRE-COMMIT phase
        List<VoteMessage> prepareVotes = waitForMessages(MessageType.CONSENSUS_VOTE_PREPARE, currentView);
        prepareQC = createQC(prepareVotes);
        // FAULT: leader sends a valid QC for a different block to swap what gets locked
        prepareQC = checkSwapQCFault(prepareQC, highQC);

        blockchain.setPrepareQC(prepareQC);
        PreCommitMessage preCommitMessage = new PreCommitMessage(systemConfig.getLocalId(), currentView, prepareQC);
        link.broadcast(preCommitMessage);
        
        // Leader also votes directly
        voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView, 
            MessageType.CONSENSUS_VOTE_PRE_COMMIT, preCommitMessage.getBlock());
        voteMessage.setSigShare(systemConfig.getMyKeyShare().sign(voteMessage.createVoteDigest()));
        getQueue(currentView, MessageType.CONSENSUS_VOTE_PRE_COMMIT).offer(voteMessage);  
        
        // COMMIT phase
        List<VoteMessage> preCommitVotes = waitForMessages(MessageType.CONSENSUS_VOTE_PRE_COMMIT, currentView);
        
        QuorumCertificate preCommitQC = createQC(preCommitVotes);
        blockchain.setLockQC(preCommitQC);
        CommitMessage commitMessage = new CommitMessage(systemConfig.getLocalId(), currentView, preCommitQC);
        link.broadcast(commitMessage);

        // Leader also votes directly
        voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView, 
            MessageType.CONSENSUS_VOTE_COMMIT, commitMessage.getBlock());
        voteMessage.setSigShare(systemConfig.getMyKeyShare().sign(voteMessage.createVoteDigest()));
        getQueue(currentView, MessageType.CONSENSUS_VOTE_COMMIT).offer(voteMessage);

        // DECIDE phase
        List<VoteMessage> commitVotes = waitForMessages(MessageType.CONSENSUS_VOTE_COMMIT, currentView);

        QuorumCertificate commitQC = createQC(commitVotes);
        DecideMessage decideMessage = new DecideMessage(systemConfig.getLocalId(), currentView, commitQC);
        link.broadcast(decideMessage);

        Block decidedBlock = commitQC.getBlock();
        blockchain.executeBlock(decidedBlock);
        blockchain.markViewDecided(currentView);
        sendClientReply(decidedBlock, decidedBlock.getClientId());
    }

    private <T extends Message> List<T> waitForMessages(MessageType type, long viewNumber) {
        List<T> messages = new ArrayList<>();
        BlockingQueue<Message> queue = getQueue(viewNumber, type);

        for (int i = 0; i < systemConfig.getQuorumSize(); i++) {
            try {
                Message msg = queue.take();
                messages.add((T) msg);
            }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                LOGGER.warning("Interrupted while waiting for " + type + " messages");
                break;
            }
        }
        return messages;
    }
    
    private QuorumCertificate getHighQC(List<NewViewMessage> messages) {
        NewViewMessage best = messages.get(0);
        for (NewViewMessage msg : messages) {
            if (msg.getQuorumCertificate().getViewNumber() > best.getQuorumCertificate().getViewNumber())
                best = msg;
        }
        return best.getQuorumCertificate();
    }

    private Block createLeaf(byte[] parentHash, byte[] command, String clientId) {
        return new Block(parentHash, command, clientId, currentView);
    }

    private void startReplica() {
        LOGGER.info("Replica " + systemConfig.getLocalId() + " starting view " + currentView);

        // reset hasVotedInPhase
        Arrays.fill(hasVotedInPhase, false);

        // send Msg(new-view, ⊥, prepareQC) to leader(curView + 1)
        QuorumCertificate prepareQC = blockchain.getHighQC();
        // FAULT: artificially inflate the view number in the QC ( é falha ? )
        prepareQC = checkHigherQC(prepareQC);

        NewViewMessage newViewMessage = new NewViewMessage(systemConfig.getLocalProcess().getId(), currentView - 1, prepareQC);

        // FAULT: impersonate another peer when sending newView msg to leader
        checkImpersonateFault(newViewMessage);
        
        link.send(newViewMessage, currentLeader);
        
        // wait for prepare message from leader
        PrepareMessage prepareMessage = (PrepareMessage)waitForMessage(MessageType.CONSENSUS_PREPARE);
        if (prepareMessage == null) {
            LOGGER.warning("Timeout waiting for PREPARE, moving to next view");
            return;
        }

        // Remember the command being proposed so we can remove it later, if its decided
        final byte[] decidedCommand = prepareMessage.getProposal().getCommand();
        final String clientThatProposed = prepareMessage.getProposal().getClientId();

        // Reject proposals for commands we never received — possible Byzantine leader
        // Timeout is given for possible network delays between client-replica communication
        if (!pendingCommandContains(decidedCommand, clientThatProposed, 2000)) {
            LOGGER.warning("Leader proposed a command not in our pending queue — possible Byzantine leader, ignoring");
            return;
        }

        if (!blockchain.safeNode(prepareMessage)) {
            LOGGER.warning("Unsafe proposal received, ignoring");
            return;
        }

        // FAULT: crash replica
        checkCrashFault();

        // send prepare vote to leader
        sendVote(prepareMessage.getProposal(), MessageType.CONSENSUS_VOTE_PREPARE);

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

        // Byzantine leader might send a valid QC for a different block to swap what gets locked
        if (!Arrays.equals(preCommitMessage.getPrepareQC().getBlockHash(), prepareMessage.getProposal().getHash())) {
            LOGGER.warning("PRE_COMMIT QC block hash mismatch with PREPARE proposal — possible Byzantine leader");
            return;
        }

        blockchain.setPrepareQC(preCommitMessage.getPrepareQC());

        // send precommit vote to leader
        sendVote(preCommitMessage.getPrepareQC().getBlock(), MessageType.CONSENSUS_VOTE_PRE_COMMIT);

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

        if (!Arrays.equals(commitMessage.getPreCommitQC().getBlockHash(), prepareMessage.getProposal().getHash())) {
            LOGGER.warning("COMMIT QC block hash mismatch with PREPARE proposal — possible Byzantine leader");
            return;
        }

        blockchain.setLockQC(commitMessage.getPreCommitQC());

        // send commit vote to leader
        sendVote(commitMessage.getPreCommitQC().getBlock(), MessageType.CONSENSUS_VOTE_COMMIT);

        // wait for decide message from leader
        DecideMessage decideMessage = (DecideMessage)waitForMessage(MessageType.CONSENSUS_DECIDE);
        if (decideMessage == null) {
            LOGGER.warning("Timeout waiting for DECIDE, moving to next view");
            return;
        }

        if (!blockchain.verifyQC(decideMessage.getCommitQC())) {
            LOGGER.warning("Invalid DECIDE QC");
            return;
        }

        if (!Arrays.equals(decideMessage.getCommitQC().getBlockHash(), prepareMessage.getProposal().getHash())) {
            LOGGER.warning("DECIDE QC block hash mismatch with PREPARE proposal — possible Byzantine leader");
            return;
        }

        Block decidedBlock = decideMessage.getCommitQC().getBlock();
        blockchain.executeBlock(decidedBlock);
        blockchain.markViewDecided(currentView);

        Iterator<PayloadMessage> it = pendingCommands.iterator();
        while (it.hasNext()) {
            PayloadMessage pm = it.next();
            if (pm.getSenderId().equals(decidedBlock.getClientId()) &&
                    Arrays.equals(pm.getPayload(), decidedCommand)) {
                it.remove();
                break;
            }
        }
        // FAULT: confuse client by sending a fake executed command reply
        decidedBlock = checkfakeReply(decidedBlock);

        sendClientReply(decidedBlock, decidedBlock.getClientId());
    }
    
    private Message waitForMessage(MessageType type) {
        BlockingQueue<Message> queue = getQueue(currentView, type);
        try {
            Message msg = queue.poll(VIEW_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            return (Message)msg;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    private void sendVote(Block block, MessageType type) {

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
            block
        );
        
        // Produce a threshold partial signature over the vote digest
        byte[] digest = voteMessage.createVoteDigest();
        SigShare sigShare = systemConfig.getMyKeyShare().sign(digest);
        voteMessage.setSigShare(sigShare);
        
        link.send(voteMessage, currentLeader);
        LOGGER.info("Sent " + type + " vote for view " + currentView);
    }
    
    private void handleNewView(NewViewMessage msg, ProcessId sender) {
        if (!systemConfig.isPeer(sender.getId())) {
            LOGGER.warning("Received NEW_VIEW from non-peer " + sender.getId()); 
            return;
        }
        // Verify the carried QC before queueing — a Byzantine replica could advertise a
        // fake high-view QC to occupy a quorum slot and trick the leader into extending
        // from a non-existent parent block.
        if (!blockchain.verifyQC(msg.getQuorumCertificate())) {
            LOGGER.warning("Rejected NEW_VIEW from " + msg.getSenderId() + " with invalid QC");
            return;
        }
        if (msg.getViewNumber() >= currentView - 1)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_NEW_VIEW).offer(msg);
    }

    private void handlePrepare(PrepareMessage msg, ProcessId sender) {
        long msgViewNumber = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgViewNumber);
        if (sender.equals(leader) && msgViewNumber >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_PREPARE).offer(msg);
    }

    private void handlePreCommit(PreCommitMessage msg, ProcessId sender) {
        long msgViewNumber = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgViewNumber);
        if (sender.equals(leader) && msgViewNumber >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_PRE_COMMIT).offer(msg);
    }

    private void handleCommit(CommitMessage msg, ProcessId sender) {
        long msgViewNumber = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgViewNumber);
        if (sender.equals(leader) && msgViewNumber >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_COMMIT).offer(msg);
    }

    private void handleDecide(DecideMessage msg, ProcessId sender) {
        long msgViewNumber = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgViewNumber);
        if (sender.equals(leader) && msgViewNumber >= currentView)
            getQueue(msg.getViewNumber(), MessageType.CONSENSUS_DECIDE).offer(msg);
    }

    private void handleVote(VoteMessage vote, ProcessId sender) {
        if (!systemConfig.isPeer(sender.getId())) {
            LOGGER.warning("Received NEW_VIEW from non-peer " + sender.getId()); 
            return;
        }
        // Reject votes with no threshold signature share — a Byzantine replica may omit
        // the share to poison the QC without providing a traceable partial signature.
        if (vote.getSigShare() == null) {
            LOGGER.warning("Rejected vote with null SigShare from " + sender.getId());
            return;
        }
        // Reject votes for a block other than the one this leader proposed — a Byzantine
        // replica may vote on a different hash to steer the QC or occupy a quorum slot.
        if (currentProposalHash != null && !Arrays.equals(vote.getBlockHash(), currentProposalHash)) {
            LOGGER.warning("Rejected vote from " + sender.getId() + " with wrong block hash");
            return;
        }
        // check view number and replica isn't voting twice
        if (vote.getViewNumber() >= currentView && !peerSentMessage(sender, vote.getType()))
            getQueue(vote.getViewNumber(), vote.getType()).offer(vote);
    }

    private void handleClientRequest(PayloadMessage msg, ProcessId sender) {
        if (systemConfig.isClient(sender.getId()))
            pendingCommands.offer((PayloadMessage) msg);
        else { 
            LOGGER.warning("Received CLIENT_REQUEST from non-client " + sender.getId()); 
        }
    }
    

    // check if a peer has already sent a vote of a certain type in the current view
    private boolean peerSentMessage(ProcessId peer, MessageType type) {
        BlockingQueue<Message> queue = getQueue(currentView, type);
        for (Message message : queue) {
            if (message.getSenderId().equals(peer.getId()))
                return true;
        }
        return false;
    }

    private QuorumCertificate createQC(List<VoteMessage> votes) {
        // All votes agree on these fields — take from the first
        VoteMessage first = votes.get(0);
        MessageType type      = first.getType();
        long        viewNumber = first.getViewNumber();
        Block      block  = first.getBlock();

        // Collect the partial SigShares into an array for the threshold scheme
        SigShare[] sigShares = new SigShare[votes.size()];
        for (int i = 0; i < votes.size(); i++)
            sigShares[i] = votes.get(i).getSigShare();

        return new QuorumCertificate(type, viewNumber, block, sigShares, false);
    }
    
    private boolean pendingCommandContains(byte[] command, String clientId, long timeoutMillis) {
        long start = System.currentTimeMillis();

        while (System.currentTimeMillis() - start < timeoutMillis) {
            for (PayloadMessage pending : pendingCommands) {
                if (pending.getSenderId().equals(clientId) &&
                        Arrays.equals(pending.getPayload(), command)) {
                    return true;
                }
            }

            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        return false; // timeout reached
    }

    private void sendClientReply(Block block, String clientId) {
        if (clientId == null) return;
        ProcessId client = systemConfig.getClients().get(clientId);
        if (client == null) return;
        PayloadMessage reply = new PayloadMessage(
            systemConfig.getLocalId(), block.getCommand(), Message.MessageType.CLIENT_REPLY);
        link.send(reply, client);
    }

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

    private void cleanupOldViewsStore() {
        // leader needs messages from currView-1 for NEW_VIEW phase
        long minViewToKeep = currentView - 1;

        // discard msgs older than currView-1
        viewMessageStore.entrySet().removeIf(entry -> entry.getKey() < minViewToKeep);
    }

    
    // ============= BYZANTINE BEHAVIOUR METHODS ===============================

    private QuorumCertificate checkHigherQC(QuorumCertificate prepareQC) {
        if ("higherQC".equals(byzantineType)) {
            prepareQC.setViewNumber(prepareQC.getViewNumber() + 100); // inflate view number by 100
            LOGGER.info("⚡ Byzantine: inflating QC view number to 100");
            return prepareQC;
        }
        return prepareQC;
    }

    private void checkImpersonateFault(NewViewMessage newViewMessage) {
        if ("impersonate".equals(byzantineType)  && this.targetPeerId != null) {
            LOGGER.info("⚡ Byzantine: impersonating peer " + targetPeerId);
            newViewMessage.setSenderId(this.targetPeerId);
        }
    }

    private void checkCrashFault() {
        if ("crash".equals(byzantineType)) {
            LOGGER.info("⚡ Byzantine: crashing ");
            System.exit(0);
        }
    }

    private Block checkfakeReply(Block decidedBlock) {
        if ("fakeReply".equals(byzantineType)) {
            LOGGER.info("⚡ Byzantine replica: sending fake client reply for decided block");
            decidedBlock.setCommand(("fake_reply_for_" + new String(decidedBlock.getCommand())).getBytes());
            return decidedBlock;
        }
        return decidedBlock;
    }

    private byte[] checkFakeProposalFault(byte[] originalCommand) {
        if ("fakeProposal".equals(byzantineType)) {
            LOGGER.info("⚡ Byzantine leader: proposing a fake command");
            return ("fake_command_" + System.currentTimeMillis()).getBytes();
        }
        return originalCommand;
    }

    private QuorumCertificate checkSwapQCFault(QuorumCertificate prepareQC, QuorumCertificate highQC) {
        if ("swapQC".equals(byzantineType)) {
            prepareQC = highQC;
            LOGGER.info("⚡ Byzantine leader: swapping PREPARE QC with a different block's QC");
            return prepareQC;
        }
        return prepareQC;
    } 

    private void checkFakeClientRequestFault() {
        if ("fakeClientRequest".equals(byzantineType)) {
            byte[] fakePayload = "fake client req".getBytes();
            PayloadMessage fakeRequest = new PayloadMessage(systemConfig.getLocalId(), fakePayload, Message.MessageType.CLIENT_REQUEST);
            for (ProcessId peer : systemConfig.getPeers().values()) {
                if (!peer.equals(systemConfig.getLocalProcess())) {
                    link.send(fakeRequest, peer);
                }
            }
            LOGGER.info("⚡ Byzantine: sending fake client request to all peers");
        }
    }
}