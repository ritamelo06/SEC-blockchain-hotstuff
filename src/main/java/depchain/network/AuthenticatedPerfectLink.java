package depchain.network;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.crypto.SecretKey;

import depchain.config.SystemConfig;
import depchain.crypto.CryptoUtils;
import depchain.crypto.diffiehellman.DHManager;
import depchain.crypto.diffiehellman.DHMessage;
import depchain.crypto.diffiehellman.DHMessage.DHMessageType;
import depchain.network.Message.MessageType;

/**
 * Authenticated Perfect Links implementation.
 * 
 * - Sequence numbers for deduplication and ordering
 * - Acknowledgments for reliability
 * - Retransmission with exponential backoff
 * - HMACs for authentication
 */
public class AuthenticatedPerfectLink {
    private static final Logger LOGGER = Logger.getLogger(AuthenticatedPerfectLink.class.getName());
    
    // Constants
    private static final int MAX_PACKET_SIZE = 65535;
    private static final int SO_TIMEOUT_MS = 1000;
    private static final int CLEANUP_INTERVAL_MS = 30000;
    private static final int MAX_DELIVERED_TRACK_SIZE = 100000;
    
    // Core components
    private final DatagramSocket socket;
    private final SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    // Diffie-Hellman
    private final DHManager dhManager;
    
    // Message tracking
    private final Map<String, AtomicLong> nextSeqNumbers;  // Per destination
    private final Map<MessageKey, Long> deliveredMessages;  // For deduplication (with timestamp)

    // seqNumber -> (ProcessId -> PendingMessage)
    Map<Long, Map<String, PendingMessage>> pendingMessages = new ConcurrentHashMap<>(); // Awaiting ACK
    private final Map<String, Long> lastHeartbeat;  // For failure detection
    
    // Threading
    private final ExecutorService executor;
    private final BlockingQueue<ReceivedMessage> receiveQueue;
    private final ScheduledExecutorService scheduler;
    private volatile boolean running;
    private Thread receiverThread;
    private Thread processorThread;
    /**
     * Unique key for message deduplication
     */
    private static class MessageKey {
        final String senderId;
        final long seqNum;
        
        MessageKey(String senderId, long seqNum) {
            this.senderId = senderId;
            this.seqNum = seqNum;
        }
        
        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (o == null || getClass() != o.getClass()) return false;
            MessageKey that = (MessageKey) o;
            return seqNum == that.seqNum && senderId.equals(that.senderId);
        }
        
        @Override
        public int hashCode() {
            return 31 * Integer.valueOf(senderId.charAt(1)) + (int) (seqNum ^ (seqNum >>> 32));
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
        volatile boolean acked;
        long baseDelay = 1000; // Initial backoff delay in ms
        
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
        
        boolean shouldRetransmit() {
            if (acked) return false;
            long backoffTime = this.baseDelay * (long) Math.pow(10, retryCount);  // TODO: change to pow(2, retryCount) after testing
            return backoffTime <= System.currentTimeMillis() - lastSendTime;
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
            SystemConfig systemConfig,
            MessageHandler messageHandler) throws SocketException {
        
        this.systemConfig = systemConfig;
        this.messageHandler = messageHandler;
        
        // Initialize socket
        this.socket = new DatagramSocket(systemConfig.getPort());
        this.socket.setSoTimeout(SO_TIMEOUT_MS);
        
        // Initialize data structures
        this.nextSeqNumbers = new ConcurrentHashMap<>();
        this.deliveredMessages = new ConcurrentHashMap<>();
        this.pendingMessages = new ConcurrentHashMap<>();
        this.lastHeartbeat = new ConcurrentHashMap<>();
        this.receiveQueue = new LinkedBlockingQueue<>();
        
        // Initialize sequence numbers and heartbeats for all peers
        for (String peerId : systemConfig.getPeers().keySet()) {
            nextSeqNumbers.put(peerId, new AtomicLong(0));
            lastHeartbeat.put(peerId, System.currentTimeMillis());
        }
        
        // Initialize threading
        this.executor = Executors.newCachedThreadPool();
        this.scheduler = Executors.newScheduledThreadPool(2);
        this.running = true;

        // Initialize Diffie-Hellman Manager
        this.dhManager = new DHManager(systemConfig, this);
        
        // Start threads
        this.receiverThread = new Thread(this::receiveLoop, "Link-Receiver-" + systemConfig.getLocalId());
        this.processorThread = new Thread(this::processingLoop, "Link-Processor-" + systemConfig.getLocalId());
        this.receiverThread.start();
        this.processorThread.start();
        
        // Start maintenance tasks
        startRetransmissionChecker();
        startCleanupTask();
        startFailureDetector();
        
        LOGGER.info("✅ AuthenticatedPerfectLink initialized for " + String.valueOf(systemConfig.getLocalId()));
    }
    
    /**
     * Send message to specific peer
     */
    public void send(Message message, ProcessId destination) {
        if (!running) {
            LOGGER.warning("Attempted to send on closed link");
            return;
        }
        
        if (destination.getId().equals(systemConfig.getLocalProcess().getId())) {
            LOGGER.warning("Attempted to send message to self");
            return;
        }
        
        executor.submit(() -> {
            try {
                sendInternal(message, destination);
            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Failed to send message to " + destination, e);
            }
        });
    }
    
    /**
     * Broadcast message to all peers
     */
    public void broadcast(Message message) {
        if (!running) return;
        
        for (ProcessId peer : systemConfig.getPeers().values()) {
            if (!peer.getId().equals(systemConfig.getLocalProcess().getId())) {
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
        if (!message.getSenderId().equals(systemConfig.getLocalProcess().getId())) {
            throw new IllegalArgumentException("Message sender ID must match local process");
        }

        // Atomically assign sequence number and serialize: broadcast() shares the same Message
        // object across concurrent sendInternal calls, so setSequenceNumber + serialize must
        // not be interleaved with another thread's setSequenceNumber on the same object.
        long seqNum = getNextSequenceNumber(destination.getId());
        byte[] data;
        synchronized (message) {
            message.setSequenceNumber(seqNum);
            data = message.serialize();
        }

        SecretKey sharedKey = systemConfig.getSymmetricKeys().get(destination.getId());
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream dos = new DataOutputStream(baos)) {
            dos.writeInt(data.length);
            dos.write(data);
            
            if (message instanceof DHMessage || message instanceof PayloadMessage) { // DH and payload messages use digital signature

                byte[] digitalSignature = CryptoUtils.sign(data, systemConfig.getPrivateKey());
                dos.writeInt(digitalSignature.length);
                dos.write(digitalSignature);
                
            } else { // default communication messages need symmetric key

                byte[] hmac = CryptoUtils.generateHmac(data, sharedKey);
                dos.writeInt(hmac.length);
                dos.write(hmac);
            }
        }
        
        byte[] packetData = baos.toByteArray();
        
        // Create pending message for retransmission tracking
        PendingMessage pending = new PendingMessage(message, destination, packetData);
        pendingMessages.computeIfAbsent(seqNum, k -> new ConcurrentHashMap<>())
               .put(destination.getId(), pending);
        
        // Send first time
        sendPacket(packetData, destination);
        pending.markSent();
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
     * Send acknowledgment for messages that use HMAC (default)
     */
    public void sendAck(String destinationId, long ackedSeqNum) {
        try {            
            ProcessId dest = systemConfig.getProcessId(destinationId);
            if (dest == null) return;
            
            long seqNum = getNextSequenceNumber(destinationId);

            byte[] data = null;
            byte[] integrityCheck = null;
                    
            // check if symmectric key was already created (DH done)
            SecretKey sharedKey = systemConfig.getSymmetricKeys().get(destinationId);

            if (sharedKey == null) { // DH hasn't been done yet
                DHMessage dhMessage = new DHMessage(
                    systemConfig.getLocalProcess().getId(), seqNum, ackedSeqNum
                );
                data = dhMessage.serialize();
                integrityCheck = CryptoUtils.sign(data, systemConfig.getPrivateKey());
            }
            else { // DH has been done
                AcknowledgmentMessage ackMessage = new AcknowledgmentMessage(
                    systemConfig.getLocalProcess().getId(), seqNum, ackedSeqNum
                );
                data = ackMessage.serialize();
                integrityCheck = CryptoUtils.generateHmac(data, sharedKey);
            }

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (DataOutputStream dos = new DataOutputStream(baos)) {
                dos.writeInt(data.length);
                dos.write(data);
                dos.writeInt(integrityCheck.length);
                dos.write(integrityCheck);
            }
            
            sendPacket(baos.toByteArray(), dest);
            
        } catch (Exception e) {
            LOGGER.warning("Failed to send ACK" + e);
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
     * Process received packet - hmac verification and deduplication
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

            int integrityCheckLength = dis.readInt();
            byte[] integrityCheck = new byte[integrityCheckLength];
            dis.readFully(integrityCheck);

            // Deserialize message
            Message message = Message.deserialize(data);
            System.out.println(message.toString());
            
            // Update heartbeat
            lastHeartbeat.put(message.getSenderId(), System.currentTimeMillis());
            
            if (message instanceof DHMessage || message instanceof PayloadMessage) { // handle DH and payload messages (digital signature check)
         
                PublicKey publicKey = systemConfig.getPublicKeys().get(message.getSenderId());
                if (publicKey == null) {
                    LOGGER.warning("Public key non existent with " + message.getSenderId());
                    return;
                }
                if (!CryptoUtils.verify(data, integrityCheck, publicKey)) {
                    LOGGER.warning("❌ Invalid DS from " + message.getSenderId());
                    return;
                }
            } 
            else { // handle not DH Messages (HMAC check)
                
                SecretKey symmetricKey = systemConfig.getSymmetricKeys().get(message.getSenderId());
                if (symmetricKey == null) {
                    LOGGER.warning("Shared key not established yet with " + message.getSenderId());
                    return;
                }
                if (!CryptoUtils.verify(data, symmetricKey, integrityCheck)) {
                    LOGGER.warning("❌ Invalid HMAC from " + message.getSenderId());
                    return;
                }
            }
            
            // Check for duplicate
            MessageKey key = new MessageKey(message.getSenderId(), message.getSequenceNumber());
            if (deliveredMessages.containsKey(key)) {
                LOGGER.warning("🔄 Duplicate message detected: " + key);

                if (!(message instanceof AcknowledgmentMessage) &&
                !(message instanceof DHMessage && ((DHMessage)message).getDHType() == DHMessageType.ACK_DH))
                    sendAck(message.getSenderId(), message.getSequenceNumber());
                return;
            }

            // Mark as delivered (with timestamp for cleanup)
            deliveredMessages.put(key, System.currentTimeMillis());
            
            // Send ACK
            if (!(message instanceof AcknowledgmentMessage) &&
                !(message instanceof DHMessage && ((DHMessage)message).getDHType() == DHMessageType.ACK_DH))
                sendAck(message.getSenderId(), message.getSequenceNumber());

            // Queue for processing
            receiveQueue.offer(new ReceivedMessage(message, systemConfig.getPeers().get(message.getSenderId())));
            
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
                    // ACK messages either from DH or default communications
                    if (received.message instanceof AcknowledgmentMessage) {
                        handleAck(received.message);
                    } 
                    else if (received.message instanceof DHMessage) {

                        if (((DHMessage)received.message).getDHType() == DHMessageType.ACK_DH)
                            handleAck(received.message);

                        dhManager.handleDHMessage((DHMessage)received.message);
                    } 
                    else {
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
     * Handle acknowledgment DH message
     */
    private void handleAck(Message ackMessage) {

        long ackedSeq;
        try {
            ackedSeq = ((AcknowledgmentMessage)ackMessage).getAckedSequenceNumber();
        } catch (Exception e) {
            ackedSeq = ((DHMessage)ackMessage).getAckedSequenceNumber();
        }

        String senderId = ackMessage.getSenderId();

        Map<String, PendingMessage> innerMap = pendingMessages.get(ackedSeq);
        if (innerMap == null) {
            return;  // Already cleaned up or duplicate ACK — safe to ignore
        }

        PendingMessage pending = innerMap.get(senderId);
        if (pending == null) {
            return;  // Already acked and removed — safe to ignore
        }

        if (pending != null) {
            pending.acked = true;
            pendingMessages.get(ackedSeq).remove(ackMessage.getSenderId());
            LOGGER.warning("✅ Received ACK for seq=" + ackedSeq + " from " + ackMessage.getSenderId());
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
        }, systemConfig.getRetransmitTimeoutMs(), systemConfig.getRetransmitTimeoutMs() / 2, TimeUnit.MILLISECONDS);
    }
    
    /**
     * Check for messages needing retransmission
     */
    public void checkRetransmissions() {
        Iterator<Map.Entry<Long, Map<String, PendingMessage>>> outerIter =
                pendingMessages.entrySet().iterator();

        while (outerIter.hasNext()) {
            Map.Entry<Long, Map<String, PendingMessage>> outerEntry = outerIter.next();
            Long seq = outerEntry.getKey();
            Map<String, PendingMessage> innerMap = outerEntry.getValue();

            if (innerMap == null || innerMap.isEmpty()) {
                outerIter.remove();
                continue;
            }

            Iterator<Map.Entry<String, PendingMessage>> innerIter = innerMap.entrySet().iterator();
            while (innerIter.hasNext()) {
                Map.Entry<String, PendingMessage> innerEntry = innerIter.next();
                String processId = innerEntry.getKey();
                PendingMessage pending = innerEntry.getValue();

                if (pending.acked) {
                    innerIter.remove();
                    continue;
                }

                if (pending.shouldRetransmit()) {
                    try {
                        sendPacket(pending.signedData, pending.destination);
                        pending.markSent();
                        LOGGER.warning("🔄 Retransmitting seq=" + seq +
                                " to process " + processId +
                                " (attempt " + pending.retryCount + ")");
                    } catch (IOException e) {
                        LOGGER.log(Level.WARNING, "Retransmission failed for seq=" + seq +
                                " process=" + processId, e);
                    }
                }
            }

            if (innerMap.isEmpty()) {
                outerIter.remove();
            }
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
        }, systemConfig.getFailureDetectionTimeoutMs(), systemConfig.getFailureDetectionTimeoutMs() / 2, TimeUnit.MILLISECONDS);
    }
    
    /**
     * Check for failed peers
     */
    public void checkFailures() {
        long now = System.currentTimeMillis();
        
        for (Map.Entry<String, Long> entry : lastHeartbeat.entrySet()) {
            String peerId = entry.getKey();
            long lastSeen = entry.getValue();
            
            if (!peerId.equals(systemConfig.getLocalId()) && 
                now - lastSeen > systemConfig.getFailureDetectionTimeoutMs()) {
                LOGGER.warning("⚠️ Peer " + peerId + " suspected faulty (last seen " + 
                              (now - lastSeen) + "ms ago)");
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
     * Execute diffie-hellman for replicas
     */
    public void diffieHellmanReplica() {

        dhManager.startExchangesWithOtherPeers();

        while (systemConfig.getSymmetricKeys().size() < systemConfig.getQuorumSize() ) {
            try { Thread.sleep(100); } catch (Exception e) {}
        }
    }

    /**
     * Execute diffie-hellman for replicas
     */
    public void diffieHellmanClient() {

        dhManager.startExchangesWithAllPeers();

        while (systemConfig.getSymmetricKeys().size() < systemConfig.getQuorumSize() ) {
            try { Thread.sleep(100); } catch (Exception e) {}
        }
    }
    
    /**
     * Get next sequence number for a destination
     */
    public long getNextSequenceNumber(String destinationId) {
        return nextSeqNumbers.computeIfAbsent(destinationId, k -> new AtomicLong(0)).incrementAndGet();
    }
    
    /**
     * Close the link
     */
    public void close() {
        LOGGER.info("Closing AuthenticatedPerfectLink for " + systemConfig.getLocalProcess());
        running = false;
        
        // Interrupt threads
        if (receiverThread != null) receiverThread.interrupt();
        if (processorThread != null) processorThread.interrupt();
        
        // Shutdown executors
        scheduler.shutdownNow();
        executor.shutdownNow();
        dhManager.shutdown();
        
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
    public ProcessId getLocalProcess() { return systemConfig.getLocalProcess(); }
    public Map<String, ProcessId> getPeers() { return Collections.unmodifiableMap(systemConfig.getPeers()); }
    public boolean isRunning() { return running; }
}