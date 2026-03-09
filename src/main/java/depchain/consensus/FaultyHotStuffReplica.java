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

    // How long a replica waits for a leader message before timing out the view.
    private static final int VIEW_TIMEOUT_MS = 60000;

    // How long the leader waits to collect NEW_VIEW messages before giving up.
    // Should be >= VIEW_TIMEOUT_MS so slow replicas have time to catch up.
    private static final int NEW_VIEW_COLLECT_TIMEOUT_MS = 70000;

    // How long startReplica() waits for a client command to appear in the
    // pending queue before deciding the leader's proposal is illegitimate.
    // Increased from 2 s to accommodate slower network / client startup.
    private static final int PENDING_COMMAND_WAIT_MS = 10000;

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
            System.out.println("Failed to initialize FaultyHotStuffReplica: " + e.getMessage());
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

    // Interval (in views) between key-refresh rounds.
    private static final int KEY_REFRESH_INTERVAL = 5;

    // Sentinel payload written into a block to signal "after deciding this view,
    // everyone must do a DH key refresh before starting the next view."
    // A single unlikely byte sequence is enough — it is never a real command.
    private static final byte[] KEY_REFRESH_SENTINEL = new byte[]{
        (byte)0xDE, (byte)0xAD, (byte)0xBE, (byte)0xEF,
        (byte)0xCA, (byte)0xFE, (byte)0xBA, (byte)0xBE
    };

    private void start() {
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
     * Returns true if this view should be used to coordinate a key refresh.
     * Only the leader calls this to decide what command to embed.
     */
    private boolean isKeyRefreshView(long view) {
        return view > 1 && view % KEY_REFRESH_INTERVAL == 0;
    }

    /**
     * Performs key refresh. Called on EVERY replica after a key-refresh block
     * is decided, so all replicas refresh at exactly the same consensus boundary.
     */
    private void doKeyRefresh(long view) {
        System.out.println("Coordinated key refresh after view " + view);
        long refreshStart = System.currentTimeMillis();

        // Wait for any in-flight async sends (e.g. DECIDE) to complete before
        // clearing keys.
        try {
            Thread.sleep(500);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        systemConfig.clearSymmetricKeysForPeersOlderThan(refreshStart);
        link.resetForKeyRefresh();
        link.getDHManager().resetDHStatesForPeers();
        link.diffieHellmanReplica();
        link.clearPendingMessagesForPeers();
        System.out.println("Key refresh complete after view " + view);
    }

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

    // -------------------------------------------------------------------------
    // Leader path
    // -------------------------------------------------------------------------

    private void startLeader() {
        System.out.println("Leader " + systemConfig.getLocalId() + " starting view " + currentView);
        Arrays.fill(hasVotedInPhase, false);
        currentProposalHash = null;

        // The leader also sends a NEW_VIEW to itself for view currentView-1.
        QuorumCertificate prepareQC = blockchain.getHighQC();
        NewViewMessage selfNewView = new NewViewMessage(
                systemConfig.getLocalId(), currentView - 1, prepareQC);
        getQueue(currentView - 1, MessageType.CONSENSUS_NEW_VIEW).offer(selfNewView);

        // --- PREPARE phase ---
        // Use a timed wait so the leader can time out and advance rather than
        // blocking forever when fewer than quorum replicas are alive.
        List<NewViewMessage> newViewMsgs =
                waitForMessagesWithTimeout(MessageType.CONSENSUS_NEW_VIEW, currentView - 1,
                        NEW_VIEW_COLLECT_TIMEOUT_MS);
        if (newViewMsgs.size() < systemConfig.getQuorumSize()) {
            System.out.println("Leader timed out collecting NEW_VIEW (got "
                    + newViewMsgs.size() + "), advancing view");
            return;
        }

        QuorumCertificate highQC = getHighQC(newViewMsgs);

        byte[] command;
        final String commandSenderId;

        if (isKeyRefreshView(currentView)) {
            // Inject the key-refresh sentinel — do NOT consume a real client command.
            System.out.println("Leader injecting KEY_REFRESH sentinel at view " + currentView);
            command = KEY_REFRESH_SENTINEL;
            commandSenderId = systemConfig.getLocalId();
        } else {
            PayloadMessage pendingMsg;
            try {
                pendingMsg = pendingCommands.poll(NEW_VIEW_COLLECT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (pendingMsg == null) {
                System.out.println("Leader timed out waiting for a client command, advancing view");
                return;
            }
            command = pendingMsg.getPayload();
            // FAULT: leader proposes a block with a command that clients never sent
            command = checkFakeProposalFault(command);
            
            commandSenderId = pendingMsg.getSenderId();
        }
        Block curProposal = createLeaf(highQC.getBlockHash(), command, commandSenderId);
        currentProposalHash = curProposal.getHash();
    
        PrepareMessage prepareMessage = new PrepareMessage(
                systemConfig.getLocalId(), currentView, curProposal, highQC);
        link.broadcast(prepareMessage);

        // Leader votes to itself directly (skip the network).
        VoteMessage voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView,
                MessageType.CONSENSUS_VOTE_PREPARE, prepareMessage.getProposal());
        voteMessage.setSigShare(systemConfig.getMyKeyShare().sign(voteMessage.createVoteDigest()));
        getQueue(currentView, MessageType.CONSENSUS_VOTE_PREPARE).offer(voteMessage);

        // --- PRE-COMMIT phase ---
        List<VoteMessage> prepareVotes =
                waitForMessagesWithTimeout(MessageType.CONSENSUS_VOTE_PREPARE, currentView,
                        VIEW_TIMEOUT_MS);
        if (prepareVotes.size() < systemConfig.getQuorumSize()) {
            System.out.println("Leader timed out collecting PREPARE votes, advancing view");
            return;
        }

        QuorumCertificate prepareQCNew = createQC(prepareVotes);
        // FAULT: leader sends a valid QC for a different block to swap what gets locked
        prepareQC = checkSwapQCFault(prepareQC, highQC);
        if (!blockchain.verifyQC(prepareQCNew)) {
            System.out.println("Invalid QC obtained from prepare votes");
            return;
        }
        blockchain.setPrepareQC(prepareQCNew);

        PreCommitMessage preCommitMessage = new PreCommitMessage(
                systemConfig.getLocalId(), currentView, prepareQCNew);
        link.broadcast(preCommitMessage);

        voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView,
                MessageType.CONSENSUS_VOTE_PRE_COMMIT, preCommitMessage.getBlock());
        voteMessage.setSigShare(systemConfig.getMyKeyShare().sign(voteMessage.createVoteDigest()));
        getQueue(currentView, MessageType.CONSENSUS_VOTE_PRE_COMMIT).offer(voteMessage);

        // --- COMMIT phase ---
        List<VoteMessage> preCommitVotes =
                waitForMessagesWithTimeout(MessageType.CONSENSUS_VOTE_PRE_COMMIT, currentView,
                        VIEW_TIMEOUT_MS);
        if (preCommitVotes.size() < systemConfig.getQuorumSize()) {
            System.out.println("Leader timed out collecting PRE_COMMIT votes, advancing view");
            return;
        }

        QuorumCertificate preCommitQC = createQC(preCommitVotes);
        if (!blockchain.verifyQC(preCommitQC)) {
            System.out.println("Invalid QC obtained from preCommit votes");
            return;
        }
        blockchain.setLockQC(preCommitQC);

        CommitMessage commitMessage = new CommitMessage(
                systemConfig.getLocalId(), currentView, preCommitQC);
        link.broadcast(commitMessage);

        voteMessage = new VoteMessage(systemConfig.getLocalId(), currentView,
                MessageType.CONSENSUS_VOTE_COMMIT, commitMessage.getBlock());
        voteMessage.setSigShare(systemConfig.getMyKeyShare().sign(voteMessage.createVoteDigest()));
        getQueue(currentView, MessageType.CONSENSUS_VOTE_COMMIT).offer(voteMessage);

        // --- DECIDE phase ---
        List<VoteMessage> commitVotes =
                waitForMessagesWithTimeout(MessageType.CONSENSUS_VOTE_COMMIT, currentView,
                        VIEW_TIMEOUT_MS);
        if (commitVotes.size() < systemConfig.getQuorumSize()) {
            System.out.println("Leader timed out collecting COMMIT votes, advancing view");
            return;
        }

        QuorumCertificate commitQC = createQC(commitVotes);
        if (!blockchain.verifyQC(commitQC)) {
            System.out.println("Invalid QC obtained from commit votes");
            return;
        }

        DecideMessage decideMessage = new DecideMessage(
                systemConfig.getLocalId(), currentView, commitQC);
        link.broadcast(decideMessage);

        Block decidedBlock = commitQC.getBlock();
        blockchain.executeBlock(decidedBlock);
        blockchain.markViewDecided(currentView);

        if (Arrays.equals(decidedBlock.getCommand(), KEY_REFRESH_SENTINEL)) {
            // All replicas will see this sentinel and refresh keys together.
            doKeyRefresh(currentView);
        } else {
            sendClientReply(decidedBlock, decidedBlock.getClientId());
        }
    }

    // -------------------------------------------------------------------------
    // Replica path
    // -------------------------------------------------------------------------

    private void startReplica() {
        System.out.println("Replica " + systemConfig.getLocalId() + " starting view " + currentView);
        Arrays.fill(hasVotedInPhase, false);

        QuorumCertificate prepareQC = blockchain.getHighQC();
        // FAULT: artificially inflate the view number in the QC 
        prepareQC = checkHigherQC(prepareQC);
        NewViewMessage newViewMessage = new NewViewMessage(
                systemConfig.getLocalProcess().getId(), currentView - 1, prepareQC);

        // FAULT: impersonate another peer when sending newView msg to leader
        checkImpersonateFault(newViewMessage);
        link.send(newViewMessage, currentLeader);

        // --- Wait for PREPARE ---
        PrepareMessage prepareMessage =
                (PrepareMessage) waitForMessage(MessageType.CONSENSUS_PREPARE);
        if (prepareMessage == null) {
            System.out.println("Timeout waiting for PREPARE, moving to next view");
            return;
        }

        final byte[] decidedCommand = prepareMessage.getProposal().getCommand();
        final String clientThatProposed = prepareMessage.getProposal().getClientId();

        // Skip the pending-queue check for the key-refresh sentinel — it is
        // injected by the leader, not forwarded by a client, so it will never
        // appear in any replica's pendingCommands queue.
        if (!Arrays.equals(decidedCommand, KEY_REFRESH_SENTINEL) &&
                !pendingCommandContains(decidedCommand, clientThatProposed, PENDING_COMMAND_WAIT_MS)) {
            System.out.println("Leader proposed a command not in our pending queue — possible Byzantine leader, ignoring");
            return;
        }

        if (!blockchain.safeNode(prepareMessage)) {
            System.out.println("Unsafe proposal received, ignoring");
            return;
        }

        // FAULT: crash replica
        checkCrashFault();

        sendVote(prepareMessage.getProposal(), MessageType.CONSENSUS_VOTE_PREPARE);

        // --- Wait for PRE_COMMIT ---
        PreCommitMessage preCommitMessage =
                (PreCommitMessage) waitForMessage(MessageType.CONSENSUS_PRE_COMMIT);
        if (preCommitMessage == null) {
            System.out.println("Timeout waiting for PRE_COMMIT, moving to next view");
            return;
        }

        if (!blockchain.verifyQC(preCommitMessage.getPrepareQC())) {
            System.out.println("Invalid PRECOMMIT QC");
            return;
        }

        if (!Arrays.equals(preCommitMessage.getPrepareQC().getBlockHash(),
                prepareMessage.getProposal().getHash())) {
            System.out.println("PRE_COMMIT QC block hash mismatch — possible Byzantine leader");
            return;
        }

        blockchain.setPrepareQC(preCommitMessage.getPrepareQC());
        sendVote(preCommitMessage.getPrepareQC().getBlock(), MessageType.CONSENSUS_VOTE_PRE_COMMIT);

        // --- Wait for COMMIT ---
        CommitMessage commitMessage =
                (CommitMessage) waitForMessage(MessageType.CONSENSUS_COMMIT);
        if (commitMessage == null) {
            System.out.println("Timeout waiting for COMMIT, moving to next view");
            return;
        }

        if (!blockchain.verifyQC(commitMessage.getPreCommitQC())) {
            System.out.println("Invalid COMMIT QC");
            return;
        }

        if (!Arrays.equals(commitMessage.getPreCommitQC().getBlockHash(),
                prepareMessage.getProposal().getHash())) {
            System.out.println("COMMIT QC block hash mismatch — possible Byzantine leader");
            return;
        }

        blockchain.setLockQC(commitMessage.getPreCommitQC());
        sendVote(commitMessage.getPreCommitQC().getBlock(), MessageType.CONSENSUS_VOTE_COMMIT);

        // --- Wait for DECIDE ---
        DecideMessage decideMessage =
                (DecideMessage) waitForMessage(MessageType.CONSENSUS_DECIDE);
        if (decideMessage == null) {
            System.out.println("Timeout waiting for DECIDE, moving to next view");
            return;
        }

        if (!blockchain.verifyQC(decideMessage.getCommitQC())) {
            System.out.println("Invalid DECIDE QC");
            return;
        }

        if (!Arrays.equals(decideMessage.getCommitQC().getBlockHash(),
                prepareMessage.getProposal().getHash())) {
            System.out.println("DECIDE QC block hash mismatch — possible Byzantine leader");
            return;
        }

        Block decidedBlock = decideMessage.getCommitQC().getBlock();
        blockchain.executeBlock(decidedBlock);
        blockchain.markViewDecided(currentView);

        if (Arrays.equals(decidedBlock.getCommand(), KEY_REFRESH_SENTINEL)) {
            // Coordinated key refresh — all replicas do this at the same decided boundary.
            doKeyRefresh(currentView);
        } else {
            // Remove the decided command from the pending queue.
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
    }

    // -------------------------------------------------------------------------
    // Waiting helpers
    // -------------------------------------------------------------------------

    /**
     * Collects exactly quorumSize messages, blocking indefinitely.
     * Only used internally where a timeout wrapper is always applied instead.
     */
    @SuppressWarnings("unchecked")
    private <T extends Message> List<T> waitForMessages(MessageType type, long viewNumber) {
        List<T> messages = new ArrayList<>();
        BlockingQueue<Message> queue = getQueue(viewNumber, type);

        for (int i = 0; i < systemConfig.getQuorumSize(); i++) {
            try {
                messages.add((T) queue.take());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return messages;
    }

    /**
     * Collects up to quorumSize messages, returning early after {@code timeoutMs}
     * with however many arrived.  Callers must check the returned list size.
     */
    @SuppressWarnings("unchecked")
    private <T extends Message> List<T> waitForMessagesWithTimeout(
            MessageType type, long viewNumber, long timeoutMs) {

        List<T> messages = new ArrayList<>();
        BlockingQueue<Message> queue = getQueue(viewNumber, type);
        long deadline = System.currentTimeMillis() + timeoutMs;

        while (messages.size() < systemConfig.getQuorumSize()) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) break;
            try {
                Message msg = queue.poll(remaining, TimeUnit.MILLISECONDS);
                if (msg == null) break; // timed out
                messages.add((T) msg);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        return messages;
    }

    /**
     * Waits for a single message of the given type for the current view,
     * timing out after VIEW_TIMEOUT_MS.
     */
    private Message waitForMessage(MessageType type) {
        BlockingQueue<Message> queue = getQueue(currentView, type);
        try {
            return queue.poll(VIEW_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }

    // -------------------------------------------------------------------------
    // Voting
    // -------------------------------------------------------------------------

    private void sendVote(Block block, MessageType type) {
        boolean hasVoted = false;
        switch (type) {
            case CONSENSUS_VOTE_PREPARE:
                hasVoted = hasVotedInPhase[0];
                hasVotedInPhase[0] = true;
                break;
            case CONSENSUS_VOTE_PRE_COMMIT:
                hasVoted = hasVotedInPhase[1];
                hasVotedInPhase[1] = true;
                break;
            case CONSENSUS_VOTE_COMMIT:
                hasVoted = hasVotedInPhase[2];
                hasVotedInPhase[2] = true;
                break;
            default:
                break;
        }
        if (hasVoted) {
            System.out.println("Already voted in this phase!");
            return;
        }

        VoteMessage voteMessage = new VoteMessage(
                systemConfig.getLocalId(), currentView, type, block);

        byte[] digest = voteMessage.createVoteDigest();
        SigShare sigShare = systemConfig.getMyKeyShare().sign(digest);
        voteMessage.setSigShare(sigShare);

        link.send(voteMessage, currentLeader);
    }

    // -------------------------------------------------------------------------
    // Message handlers (called from the network thread)
    // -------------------------------------------------------------------------

    private void handleNewView(NewViewMessage msg, ProcessId sender) {
        if (!systemConfig.isPeer(sender.getId())) {
            System.out.println("Received NEW_VIEW from non-peer " + sender.getId());
            return;
        }
        if (!blockchain.verifyQC(msg.getQuorumCertificate())) {
            System.out.println("Rejected NEW_VIEW from " + msg.getSenderId() + " with invalid QC");
            return;
        }
        // Accept NEW_VIEW for any view >= (currentView - 1) so messages
        // that arrive slightly early (from a faster replica) are buffered
        // rather than dropped.
        long msgView = msg.getViewNumber();
        if (msgView >= currentView - 1) {
            getQueue(msgView, MessageType.CONSENSUS_NEW_VIEW).offer(msg);
        }
    }

    private void handlePrepare(PrepareMessage msg, ProcessId sender) {
        long msgView = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgView);
        // Accept messages for the current view or any future view so that a
        // slightly-ahead leader message is buffered rather than dropped.
        if (sender.equals(leader) && msgView >= currentView) {
            getQueue(msgView, MessageType.CONSENSUS_PREPARE).offer(msg);
        }
    }

    private void handlePreCommit(PreCommitMessage msg, ProcessId sender) {
        long msgView = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgView);
        if (sender.equals(leader) && msgView >= currentView) {
            getQueue(msgView, MessageType.CONSENSUS_PRE_COMMIT).offer(msg);
        }
    }

    private void handleCommit(CommitMessage msg, ProcessId sender) {
        long msgView = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgView);
        if (sender.equals(leader) && msgView >= currentView) {
            getQueue(msgView, MessageType.CONSENSUS_COMMIT).offer(msg);
        }
    }

    private void handleDecide(DecideMessage msg, ProcessId sender) {
        long msgView = msg.getViewNumber();
        ProcessId leader = getLeaderForView(msgView);
        if (sender.equals(leader) && msgView >= currentView) {
            getQueue(msgView, MessageType.CONSENSUS_DECIDE).offer(msg);
        }
    }

    private void handleVote(VoteMessage vote, ProcessId sender) {
        if (!systemConfig.isPeer(sender.getId())) {
            System.out.println("Received vote from non-peer " + sender.getId());
            return;
        }
        if (vote.getSigShare() == null) {
            System.out.println("Rejected vote with null SigShare from " + sender.getId());
            return;
        }
        if (currentProposalHash != null &&
                !Arrays.equals(vote.getBlockHash(), currentProposalHash)) {
            System.out.println("Rejected vote from " + sender.getId() + " with wrong block hash");
            return;
        }
        long voteView = vote.getViewNumber();
        if (voteView >= currentView && !peerSentMessage(sender, vote.getType())) {
            getQueue(voteView, vote.getType()).offer(vote);
        }
    }

    private void handleClientRequest(PayloadMessage msg, ProcessId sender) {
        if (systemConfig.isClient(sender.getId()))
            pendingCommands.offer(msg);
        else
            System.out.println("Received CLIENT_REQUEST from non-client " + sender.getId());
    }

    // -------------------------------------------------------------------------
    // Utility
    // -------------------------------------------------------------------------

    private boolean peerSentMessage(ProcessId peer, MessageType type) {
        BlockingQueue<Message> queue = getQueue(currentView, type);
        for (Message message : queue) {
            if (message.getSenderId().equals(peer.getId()))
                return true;
        }
        return false;
    }

    private QuorumCertificate getHighQC(List<NewViewMessage> messages) {
        NewViewMessage best = messages.get(0);
        for (NewViewMessage msg : messages) {
            if (msg.getQuorumCertificate().getViewNumber() >
                    best.getQuorumCertificate().getViewNumber())
                best = msg;
        }
        return best.getQuorumCertificate();
    }

    private Block createLeaf(byte[] parentHash, byte[] command, String clientId) {
        return new Block(parentHash, command, clientId, currentView);
    }

    private QuorumCertificate createQC(List<VoteMessage> votes) {
        VoteMessage first = votes.get(0);
        MessageType type       = first.getType();
        long        viewNumber = first.getViewNumber();
        Block       block      = first.getBlock();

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
                Thread.sleep(50);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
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

    private BlockingQueue<Message> getQueue(long view, MessageType type) {
        return viewMessageStore
                .computeIfAbsent(view, v -> new EnumMap<>(MessageType.class))
                .computeIfAbsent(type, t -> new LinkedBlockingQueue<>());
    }

    private void cleanupOldViewsStore() {
        long minViewToKeep = currentView - 1;
        viewMessageStore.entrySet().removeIf(entry -> entry.getKey() < minViewToKeep);
    }


    
    // ============= BYZANTINE BEHAVIOUR METHODS ===============================

    private QuorumCertificate checkHigherQC(QuorumCertificate prepareQC) {
        if ("higherQC".equals(byzantineType)) {
            prepareQC.setViewNumber(prepareQC.getViewNumber() + 100); // inflate view number by 100
            System.out.println("⚡ Byzantine: inflating QC view number to 100");
            return prepareQC;
        }
        return prepareQC;
    }

    private void checkImpersonateFault(NewViewMessage newViewMessage) {
        if ("impersonate".equals(byzantineType)  && this.targetPeerId != null) {
            System.out.println("⚡ Byzantine: impersonating peer " + targetPeerId);
            newViewMessage.setSenderId(this.targetPeerId);
        }
    }

    private void checkCrashFault() {
        if ("crash".equals(byzantineType)) {
            System.out.println("⚡ Byzantine: crashing ");
            System.exit(0);
        }
    }

    private Block checkfakeReply(Block decidedBlock) {
        if ("fakeReply".equals(byzantineType)) {
            System.out.println("⚡ Byzantine replica: sending fake client reply for decided block");
            decidedBlock.setCommand(("fake_reply_for_" + new String(decidedBlock.getCommand())).getBytes());
            return decidedBlock;
        }
        return decidedBlock;
    }

    private byte[] checkFakeProposalFault(byte[] originalCommand) {
        if ("fakeProposal".equals(byzantineType)) {
            System.out.println("⚡ Byzantine leader: proposing a fake command");
            return ("fake_command_" + System.currentTimeMillis()).getBytes();
        }
        return originalCommand;
    }

    private QuorumCertificate checkSwapQCFault(QuorumCertificate prepareQC, QuorumCertificate highQC) {
        if ("swapQC".equals(byzantineType)) {
            prepareQC = highQC;
            System.out.println("⚡ Byzantine leader: swapping PREPARE QC with a different block's QC");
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
            System.out.println("⚡ Byzantine: sending fake client request to all peers");
        }
    }
}