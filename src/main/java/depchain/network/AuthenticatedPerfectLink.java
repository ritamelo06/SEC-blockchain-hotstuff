package depchain.network;

import depchain.crypto.CryptoUtils;

import java.io.*;
import java.net.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.*;

/**
 * Authenticated Perfect Links implementation.
 * 
 * - Sequence numbers for deduplication and ordering
 * - Acknowledgments for reliability
 * - Retransmission with exponential backoff
 * - Digital signatures for authentication
 */
public class AuthenticatedPerfectLink {
    private static final Logger LOGGER = Logger.getLogger(AuthenticatedPerfectLink.class.getName());
    
    // Constants
    private static final int MAX_PACKET_SIZE = 65535;
    private static final int SO_TIMEOUT_MS = 1000;
    private static final int CLEANUP_INTERVAL_MS = 30000;
    //private static final int MAX_PENDING_MESSAGES = 10000;
    private static final int MAX_DELIVERED_TRACK_SIZE = 100000;
    
    // Core components
    private final DatagramSocket socket;
    private final ProcessId localProcess;
    private final Map<Integer, ProcessId> peers;  // All known peers
    private final PrivateKey privateKey;
    private final Map<Integer, PublicKey> publicKeys;
    private final MessageHandler messageHandler;
    
    // Message tracking
    private final Map<Integer, AtomicLong> nextSeqNumbers;  // Per destination
    private final Map<MessageKey, Long> deliveredMessages;  // For deduplication (with timestamp)
    private final Map<Long, PendingMessage> pendingMessages;  // Awaiting ACK
    private final Map<Integer, Long> lastHeartbeat;  // For failure detection
    
    // Threading
    private final ExecutorService executor;
    private final BlockingQueue<ReceivedMessage> receiveQueue;
    private final ScheduledExecutorService scheduler;
    private volatile boolean running;
    private Thread receiverThread;
    private Thread processorThread;
    
    // Configuration
    private final int retransmitTimeoutMs;
    private final int maxRetransmits;
    private final int heartbeatIntervalMs;
    private final int failureDetectionTimeoutMs;
    
    /**
     * Unique key for message deduplication
     */
    private static class MessageKey {
        final int senderId;
        final long seqNum;
        
        MessageKey(int senderId, long seqNum) {
            this.senderId = senderId;
            this.seqNum = seqNum;
        }
        
        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;
            MessageKey that = (MessageKey) o;
            return senderId == that.senderId && seqNum == that.seqNum;
        }
        
        @Override
        public int hashCode() {
            return 31 * senderId + (int) (seqNum ^ (seqNum >>> 32));
        }
        
        @Override
        public String toString() {
            return "MsgKey{sender=" + senderId + ", seq=" + seqNum + "}";
        }
    }
    
    /**
     * Message waiting for acknowledgment
     */
    public static class PendingMessage {
        final Message message;
        final ProcessId destination;
        final byte[] signedData;  // Pre-signed data for retransmission
        final long firstSendTime;
        int retryCount;
        long lastSendTime;
        boolean acked;
        
        PendingMessage(Message message, ProcessId destination, byte[] signedData) {
            this.message = message;
            this.destination = destination;
            this.signedData = signedData;
            this.firstSendTime = System.currentTimeMillis();
            this.lastSendTime = firstSendTime;
            this.retryCount = 0;
            this.acked = false;
        }
        
        void markSent() {
            lastSendTime = System.currentTimeMillis();
            retryCount++;
        }
        
        boolean shouldRetransmit(int timeoutMs, int maxRetries) {
            if (acked) return false;
            if (retryCount >= maxRetries) return false;
            return System.currentTimeMillis() - lastSendTime > timeoutMs;
        }
        
        boolean isExpired(long maxAgeMs) {
            return System.currentTimeMillis() - firstSendTime > maxAgeMs;
        }
    }
    
    /**
     * Received message awaiting processing
     */
    private static class ReceivedMessage {
        final Message message;
        final ProcessId sender;
        final long receiveTime;
        
        ReceivedMessage(Message message, ProcessId sender) {
            this.message = message;
            this.sender = sender;
            this.receiveTime = System.currentTimeMillis();
        }
    }
    
    /**
     * Constructor with all parameters
     */
    public AuthenticatedPerfectLink(
            ProcessId localProcess,
            Map<Integer, ProcessId> peers,
            PrivateKey privateKey,
            Map<Integer, PublicKey> publicKeys,
            MessageHandler messageHandler,
            int port,
            int retransmitTimeoutMs,
            int maxRetransmits,
            int heartbeatIntervalMs,
            int failureDetectionTimeoutMs) throws SocketException {
        
        this.localProcess = localProcess;
        this.peers = new ConcurrentHashMap<>(peers);
        this.privateKey = privateKey;
        this.publicKeys = new ConcurrentHashMap<>(publicKeys);
        this.messageHandler = messageHandler;
        this.retransmitTimeoutMs = retransmitTimeoutMs;
        this.maxRetransmits = maxRetransmits;
        this.heartbeatIntervalMs = heartbeatIntervalMs;
        this.failureDetectionTimeoutMs = failureDetectionTimeoutMs;
        
        // Initialize socket
        this.socket = new DatagramSocket(port);
        this.socket.setSoTimeout(SO_TIMEOUT_MS);
        
        // Initialize data structures
        this.nextSeqNumbers = new ConcurrentHashMap<>();
        this.deliveredMessages = new ConcurrentHashMap<>();
        this.pendingMessages = new ConcurrentHashMap<>();
        this.lastHeartbeat = new ConcurrentHashMap<>();
        this.receiveQueue = new LinkedBlockingQueue<>();
        
        // Initialize sequence numbers and heartbeats for all peers
        for (Integer peerId : peers.keySet()) {
            nextSeqNumbers.put(peerId, new AtomicLong(0));
            lastHeartbeat.put(peerId, System.currentTimeMillis());
        }
        
        // Initialize threading
        this.executor = Executors.newCachedThreadPool();
        this.scheduler = Executors.newScheduledThreadPool(2);
        this.running = true;
        
        // Start threads
        this.receiverThread = new Thread(this::receiveLoop, "Link-Receiver-" + localProcess.getId());
        this.processorThread = new Thread(this::processingLoop, "Link-Processor-" + localProcess.getId());
        this.receiverThread.start();
        this.processorThread.start();
        
        // Start maintenance tasks
        startRetransmissionChecker();
        startHeartbeatSender();
        startCleanupTask();
        startFailureDetector();
        
        LOGGER.info("✅ AuthenticatedPerfectLink initialized for " + localProcess);
    }
    
    /**
     * Simplified constructor with defaults
     */
    public AuthenticatedPerfectLink(
            ProcessId localProcess,
            Map<Integer, ProcessId> peers,
            PrivateKey privateKey,
            Map<Integer, PublicKey> publicKeys,
            MessageHandler messageHandler,
            int port) throws SocketException {
        this(localProcess, peers, privateKey, publicKeys, messageHandler,
             port, 1000, 3, 1000, 5000);
    }
    
    /**
     * Send message to specific peer
     */
    public void send(Message message, ProcessId destination) {
        if (!running) {
            LOGGER.warning("Attempted to send on closed link");
            return;
        }
        
        if (destination.getId() == localProcess.getId()) {
            LOGGER.warning("Attempted to send message to self");
            return;
        }
        
        executor.submit(() -> {
            try {
                sendInternal(message, destination);
            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Failed to send message to " + destination, e);
                notifySendFailure(message, destination, e.getMessage());
            }
        });
    }
    
    /**
     * Broadcast message to all peers
     */
    public void broadcast(Message message) {
        if (!running) return;
        
        for (ProcessId peer : peers.values()) {
            if (peer.getId() != localProcess.getId()) {
                send(message, peer);
            }
        }
    }
    
    /**
     * Internal send implementation
     */
    private void sendInternal(Message message, ProcessId destination) 
            throws IOException, NoSuchAlgorithmException, InvalidKeyException, SignatureException {
        
        // Ensure message has correct sender and sequence number
        if (message.getSenderId() != localProcess.getId()) {
            throw new IllegalArgumentException("Message sender ID must match local process");
        }
        
        // Prepare packet: [data_length][data][signature_length][signature]
        byte[] data = message.serialize();
        byte[] dataHash = CryptoUtils.hash(data);
        byte[] signature = CryptoUtils.sign(dataHash, privateKey);
        
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.writeInt(data.length);
            dos.write(data);
            dos.writeInt(signature.length);
            dos.write(signature);
        }
        
        byte[] packetData = baos.toByteArray();
        
        // Create pending message for retransmission tracking
        PendingMessage pending = new PendingMessage(message, destination, packetData);
        pendingMessages.put(message.getSequenceNumber(), pending);
        
        // Send first time
        sendPacket(packetData, destination);
        pending.markSent();
        
        LOGGER.fine("📤 Sent " + message.getType() + " to " + destination.getId() + 
                   " [seq=" + message.getSequenceNumber() + "]");
    }
    
    /**
     * Send raw UDP packet
     */
    private void sendPacket(byte[] data, ProcessId destination) throws IOException {
        DatagramPacket packet = new DatagramPacket(
            data, data.length,
            destination.getAddress(), destination.getPort()
        );
        socket.send(packet);
    }
    
    /**
     * Send acknowledgment
     */
    private void sendAck(int destinationId, long ackedSeqNum) {
        try {
            ProcessId dest = peers.get(destinationId);
            if (dest == null) return;
            
            long seqNum = getNextSequenceNumber(destinationId);
            AcknowledgmentMessage ack = new AcknowledgmentMessage(
                localProcess.getId(), seqNum, ackedSeqNum
            );
            
            byte[] data = ack.serialize();
            byte[] dataHash = CryptoUtils.hash(data);
            byte[] signature = CryptoUtils.sign(dataHash, privateKey);
            
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (DataOutputStream dos = new DataOutputStream(baos)) {
                dos.writeInt(data.length);
                dos.write(data);
                dos.writeInt(signature.length);
                dos.write(signature);
            }
            
            sendPacket(baos.toByteArray(), dest);
            
        } catch (Exception e) {
            LOGGER.log(Level.FINE, "Failed to send ACK", e);
        }
    }
    
    /**
     * Main receive loop - reads from socket
     */
    private void receiveLoop() {
        byte[] buffer = new byte[MAX_PACKET_SIZE];
        DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        
        while (running) {
            try {
                socket.receive(packet);
                processReceivedPacket(packet);
            } catch (SocketTimeoutException e) {
                // Expected, just continue
            } catch (IOException e) {
                if (running) {
                    LOGGER.log(Level.WARNING, "Error in receive loop", e);
                }
            }
        }
    }
    
    /**
     * Process received packet - signature verification and deduplication
     */
    public void processReceivedPacket(DatagramPacket packet) {
        try {
            // Parse packet
            ByteArrayInputStream bais = new ByteArrayInputStream(
                packet.getData(), packet.getOffset(), packet.getLength()
            );
            DataInputStream dis = new DataInputStream(bais);
            
            int dataLength = dis.readInt();
            byte[] data = new byte[dataLength];
            dis.readFully(data);
            
            int signatureLength = dis.readInt();
            byte[] signature = new byte[signatureLength];
            dis.readFully(signature);
            
            // Deserialize message
            Message message = Message.deserialize(data);
            
            // Update heartbeat
            lastHeartbeat.put(message.getSenderId(), System.currentTimeMillis());
            
            // Check for duplicate
            MessageKey key = new MessageKey(message.getSenderId(), message.getSequenceNumber());
            if (deliveredMessages.containsKey(key)) {
                LOGGER.fine("🔄 Duplicate message detected: " + key);
                // Still send ACK for duplicate (in case original ACK was lost)
                sendAck(message.getSenderId(), message.getSequenceNumber());
                return;
            }
            
            // Verify signature
            PublicKey senderPublicKey = publicKeys.get(message.getSenderId());
            if (senderPublicKey == null) {
                LOGGER.warning("Unknown sender: " + message.getSenderId());
                return;
            }
            
            byte[] dataHash = CryptoUtils.hash(data);
            if (!CryptoUtils.verify(dataHash, signature, senderPublicKey)) {
                LOGGER.warning("❌ Invalid signature from " + message.getSenderId());
                return;
            }
            
            // Mark as delivered (with timestamp for cleanup)
            deliveredMessages.put(key, System.currentTimeMillis());
            
            // Send ACK
            sendAck(message.getSenderId(), message.getSequenceNumber());
            
            // Find sender process
            ProcessId sender = peers.get(message.getSenderId());
            if (sender == null) {
                LOGGER.warning("No ProcessId found for sender " + message.getSenderId());
                return;
            }
            
            // Queue for processing
            receiveQueue.offer(new ReceivedMessage(message, sender));

            LOGGER.fine("📥 Received " + message.getType() + " from " + 
                       message.getSenderId() + " [seq=" + message.getSequenceNumber() + "]");
            
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Error processing packet", e);
        }
    }
    
    /**
     * Processing loop - delivers messages to handler
     */
    private void processingLoop() {
        while (running) {
            try {
                ReceivedMessage received = receiveQueue.poll(100, TimeUnit.MILLISECONDS);
                if (received != null) {
                    // Handle ACKs specially
                    if (received.message instanceof AcknowledgmentMessage) {
                        handleAck((AcknowledgmentMessage) received.message);
                    } else {
                        // Deliver to upper layer
                        messageHandler.onMessage(received.message, received.sender);
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
    
    /**
     * Handle acknowledgment message
     */
    private void handleAck(AcknowledgmentMessage ack) {
        long ackedSeq = ack.getAckedSequenceNumber();
        PendingMessage pending = pendingMessages.get(ackedSeq);
        
        if (pending != null && !pending.acked) {
            pending.acked = true;
            pendingMessages.remove(ackedSeq);
            LOGGER.fine("✅ Received ACK for seq=" + ackedSeq + " from " + ack.getSenderId());
        }
    }
    
    /**
     * Start retransmission checker
     */
    private void startRetransmissionChecker() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                checkRetransmissions();
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Error in retransmission checker", e);
            }
        }, retransmitTimeoutMs, retransmitTimeoutMs / 2, TimeUnit.MILLISECONDS);
    }
    
    /**
     * Check for messages needing retransmission
     */
    public void checkRetransmissions() {

        List<Long> toRemove = new ArrayList<>();
        
        for (Map.Entry<Long, PendingMessage> entry : pendingMessages.entrySet()) {
            PendingMessage pending = entry.getValue();
            
            if (pending.acked) {
                toRemove.add(entry.getKey());
                continue;
            }
            
            if (pending.shouldRetransmit(retransmitTimeoutMs, maxRetransmits)) {
                try {
                    sendPacket(pending.signedData, pending.destination);
                    pending.markSent();
                    
                    LOGGER.fine("🔄 Retransmitting seq=" + entry.getKey() + 
                               " (attempt " + pending.retryCount + ")");
                    
                } catch (IOException e) {
                    LOGGER.log(Level.WARNING, "Retransmission failed", e);
                }
            }
            
            // Check if expired (give up)
            if (pending.retryCount >= maxRetransmits) {
                LOGGER.warning("❌ Max retransmits reached for seq=" + entry.getKey() + 
                              " to " + pending.destination.getId());
                notifySendFailure(pending.message, pending.destination, "Max retransmits exceeded");
                toRemove.add(entry.getKey());
            }
        }
        
        // Clean up
        for (Long seq : toRemove) {
            pendingMessages.remove(seq);
        }
    }
    
    /**
     * Start heartbeat sender
     */
    private void startHeartbeatSender() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                sendHeartbeat();
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Error sending heartbeat", e);
            }
        }, heartbeatIntervalMs, heartbeatIntervalMs, TimeUnit.MILLISECONDS);
    }
    
    /**
     * Send heartbeat to all peers
     */
    private void sendHeartbeat() {
        if (!running) return;
        
        try {
            long seqNum = getNextSequenceNumber(localProcess.getId());
            
            // Simple heartbeat message (can be extended)
            Message heartbeat = new Message(localProcess.getId(), seqNum, Message.MessageType.HEARTBEAT) {
                private static final long serialVersionUID = 1L;
            };
            
            broadcast(heartbeat);
            
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Failed to send heartbeat", e);
        }
    }
    
    /**
     * Start failure detector
     */
    private void startFailureDetector() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                checkFailures();
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Error in failure detector", e);
            }
        }, failureDetectionTimeoutMs, failureDetectionTimeoutMs / 2, TimeUnit.MILLISECONDS);
    }
    
    /**
     * Check for failed peers
     */
    public void checkFailures() {
        long now = System.currentTimeMillis();
        
        for (Map.Entry<Integer, Long> entry : lastHeartbeat.entrySet()) {
            int peerId = entry.getKey();
            long lastSeen = entry.getValue();
            
            if (now - lastSeen > failureDetectionTimeoutMs) {
                LOGGER.warning("⚠️ Peer " + peerId + " suspected faulty (last seen " + 
                              (now - lastSeen) + "ms ago)");
                
                messageHandler.onPeerSuspected(peerId, lastSeen);
            }
        }
    }
    
    /**
     * Start cleanup task for old delivered messages
     */
    private void startCleanupTask() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                cleanupDeliveredMessages();
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Error in cleanup", e);
            }
        }, CLEANUP_INTERVAL_MS, CLEANUP_INTERVAL_MS, TimeUnit.MILLISECONDS);
    }
    
    /**
     * Clean up old delivered message records
     */
    private void cleanupDeliveredMessages() {
        long cutoff = System.currentTimeMillis() - 60000; // Keep for 1 minute
        deliveredMessages.entrySet().removeIf(entry -> entry.getValue() < cutoff);
        
        // Also limit size
        if (deliveredMessages.size() > MAX_DELIVERED_TRACK_SIZE) {
            // Remove oldest 10%
            deliveredMessages.entrySet().stream()
                .sorted(Map.Entry.comparingByValue())
                .limit(deliveredMessages.size() / 10)
                .forEach(entry -> deliveredMessages.remove(entry.getKey()));
        }
    }
    
    /**
     * Get next sequence number for a destination
     */
    public long getNextSequenceNumber(int destinationId) {
        return nextSeqNumbers.computeIfAbsent(destinationId, k -> new AtomicLong(0))
                             .incrementAndGet();
    }
    
    /**
     * Notify handler of send failure
     */
    private void notifySendFailure(Message message, ProcessId destination, String reason) {
        try {
            messageHandler.onSendFailure(message, destination, reason);
        } catch (Exception e) {
            LOGGER.log(Level.WARNING, "Handler threw exception on send failure", e);
        }
    }
    
    /**
     * Check if peer is alive
     */
    public boolean isPeerAlive(int peerId) {
        Long last = lastHeartbeat.get(peerId);
        return last != null && (System.currentTimeMillis() - last) < failureDetectionTimeoutMs;
    }
    
    /**
     * Get all alive peers
     */
    public Set<Integer> getAlivePeers() {
        Set<Integer> alive = new HashSet<>();
        long now = System.currentTimeMillis();
        
        for (Map.Entry<Integer, Long> entry : lastHeartbeat.entrySet()) {
            if (now - entry.getValue() < failureDetectionTimeoutMs) {
                alive.add(entry.getKey());
            }
        }
        
        return alive;
    }
    
    /**
     * Close the link
     */
    public void close() {
        LOGGER.info("Closing AuthenticatedPerfectLink for " + localProcess);
        running = false;
        
        // Interrupt threads
        if (receiverThread != null) receiverThread.interrupt();
        if (processorThread != null) processorThread.interrupt();
        
        // Shutdown executors
        scheduler.shutdownNow();
        executor.shutdownNow();
        
        // Close socket
        socket.close();
        
        // Wait for termination
        try {
            if (!executor.awaitTermination(2, TimeUnit.SECONDS)) {
                LOGGER.warning("Executor did not terminate");
            }
            if (!scheduler.awaitTermination(2, TimeUnit.SECONDS)) {
                LOGGER.warning("Scheduler did not terminate");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        
        LOGGER.info("AuthenticatedPerfectLink closed");
    }
    
    // Getters
    public ProcessId getLocalProcess() { return localProcess; }
    public Map<Integer, ProcessId> getPeers() { return Collections.unmodifiableMap(peers); }
    public boolean isRunning() { return running; }
}