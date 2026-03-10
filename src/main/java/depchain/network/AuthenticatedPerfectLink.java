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
import java.util.Collections;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import javax.crypto.SecretKey;

import depchain.config.SystemConfig;
import depchain.crypto.CryptoUtils;
import depchain.crypto.diffiehellman.DHManager;
import depchain.crypto.diffiehellman.DHMessage;
import depchain.crypto.diffiehellman.DHMessage.DHMessageType;

/**
 * Authenticated Perfect Links implementation.
 *
 * - Sequence numbers for deduplication and ordering
 * - Acknowledgments for reliability
 * - Retransmission with exponential backoff
 * - HMACs for authentication
 *
 * Thread-safety fix: resetForKeyRefresh() now holds a write-lock that prevents
 * the receiver and retransmission threads from reading/writing the maps that are
 * being cleared. Normal send/receive operations hold the read-lock so they can
 * proceed concurrently with each other.
 */
public class AuthenticatedPerfectLink {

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
    private final Map<String, AtomicLong> nextSeqNumbers;
    private final Map<MessageKey, Long> deliveredMessages;

    // seqNumber -> (ProcessId -> PendingMessage)
    Map<Long, Map<String, PendingMessage>> pendingMessages = new ConcurrentHashMap<>();
    private final Map<String, Long> lastHeartbeat;

    /**
     * Guards the maps that are wiped during a key refresh
     * (deliveredMessages, pendingMessages, nextSeqNumbers).
     * Writers (resetForKeyRefresh) take the write lock; readers/updaters
     * (send, receive, retransmit) take the read lock.
     */
    private final ReentrantReadWriteLock resetLock = new ReentrantReadWriteLock();

    // Threading
    private final ExecutorService executor;
    private final BlockingQueue<ReceivedMessage> receiveQueue;
    private final ScheduledExecutorService scheduler;
    private volatile boolean running;
    private Thread receiverThread;
    private Thread processorThread;

    // -------------------------------------------------------------------------
    // Inner classes (unchanged)
    // -------------------------------------------------------------------------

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

    public static class PendingMessage {
        final Message message;
        final ProcessId destination;
        final byte[] signedData;
        final long firstSendTime;
        int retryCount;
        long lastSendTime;
        volatile boolean acked;
        long baseDelay = 1000;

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
            long backoffTime = this.baseDelay * (long) Math.pow(2, retryCount);
            return backoffTime <= System.currentTimeMillis() - lastSendTime;
        }

        boolean isExpired(long maxAgeMs) {
            return System.currentTimeMillis() - firstSendTime > maxAgeMs;
        }
    }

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

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    public AuthenticatedPerfectLink(
            SystemConfig systemConfig,
            MessageHandler messageHandler) throws SocketException {

        this.systemConfig = systemConfig;
        this.messageHandler = messageHandler;

        this.socket = new DatagramSocket(systemConfig.getPort());
        this.socket.setSoTimeout(SO_TIMEOUT_MS);

        this.nextSeqNumbers = new ConcurrentHashMap<>();
        this.deliveredMessages = new ConcurrentHashMap<>();
        this.pendingMessages = new ConcurrentHashMap<>();
        this.lastHeartbeat = new ConcurrentHashMap<>();
        this.receiveQueue = new LinkedBlockingQueue<>();

        for (String peerId : systemConfig.getPeers().keySet()) {
            nextSeqNumbers.put(peerId, new AtomicLong(0));
            lastHeartbeat.put(peerId, System.currentTimeMillis());
        }

        this.executor = Executors.newCachedThreadPool();
        this.scheduler = Executors.newScheduledThreadPool(2);
        this.running = true;

        this.dhManager = new DHManager(systemConfig, this);

        this.receiverThread = new Thread(this::receiveLoop, "Link-Receiver-" + systemConfig.getLocalId());
        this.processorThread = new Thread(this::processingLoop, "Link-Processor-" + systemConfig.getLocalId());
        this.receiverThread.start();
        this.processorThread.start();

        startRetransmissionChecker();
        startCleanupTask();
        startFailureDetector();
    }

    // -------------------------------------------------------------------------
    // Public send API
    // -------------------------------------------------------------------------

    public void send(Message message, ProcessId destination) {
        if (!running) {
            System.out.println("Attempted to send on closed link");
            return;
        }
        if (destination.getId().equals(systemConfig.getLocalProcess().getId())) {
            System.out.println("Attempted to send message to self");
            return;
        }
        executor.submit(() -> {
            try {
                sendInternal(message, destination);
            } catch (Exception e) {
                System.out.println("Failed to send message to " + destination);
            }
        });
    }

    public void broadcast(Message message) {
        if (!running) return;
        for (ProcessId peer : systemConfig.getPeers().values()) {
            if (!peer.getId().equals(systemConfig.getLocalProcess().getId())) {
                send(message, peer);
            }
        }
    }

    // -------------------------------------------------------------------------
    // Internal send
    // -------------------------------------------------------------------------

    private void sendInternal(Message message, ProcessId destination)
            throws IOException, NoSuchAlgorithmException, InvalidKeyException, SignatureException {

        resetLock.readLock().lock();
        try {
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

                if (message instanceof DHMessage || message instanceof PayloadMessage) {
                    byte[] digitalSignature = CryptoUtils.sign(data, systemConfig.getPrivateKey());
                    dos.writeInt(digitalSignature.length);
                    dos.write(digitalSignature);
                } else {
                    if (sharedKey == null) {
                        // Key was cleared by a concurrent reset — drop silently; retransmission
                        // will be suppressed because the pending entry won't be added.
                        System.out.println("Symmetric key not available for " + destination.getId() + " during send, dropping");
                        return;
                    }
                    byte[] hmac = CryptoUtils.generateHmac(data, sharedKey);
                    dos.writeInt(hmac.length);
                    dos.write(hmac);
                }
            }

            byte[] packetData = baos.toByteArray();
            PendingMessage pending = new PendingMessage(message, destination, packetData);
            pendingMessages.computeIfAbsent(seqNum, k -> new ConcurrentHashMap<>())
                    .put(destination.getId(), pending);

            sendPacket(packetData, destination);
            pending.markSent();
        } finally {
            resetLock.readLock().unlock();
        }
    }

    // -------------------------------------------------------------------------
    // ACK
    // -------------------------------------------------------------------------

    private void sendPacket(byte[] data, ProcessId destination) throws IOException {
        DatagramPacket packet = new DatagramPacket(
                data, data.length,
                destination.getAddress(), destination.getPort()
        );
        socket.send(packet);
    }

    public void sendAck(String destinationId, long ackedSeqNum) {
        try {
            ProcessId dest = systemConfig.getProcessId(destinationId);
            if (dest == null) return;

            long seqNum = getNextSequenceNumber(destinationId);

            byte[] data;
            byte[] integrityCheck;

            SecretKey sharedKey = systemConfig.getSymmetricKeys().get(destinationId);

            if (sharedKey == null) {
                DHMessage dhMessage = new DHMessage(
                        systemConfig.getLocalProcess().getId(), seqNum, ackedSeqNum
                );
                data = dhMessage.serialize();
                integrityCheck = CryptoUtils.sign(data, systemConfig.getPrivateKey());
            } else {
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
            System.out.println("Failed to send ACK: " + e);
        }
    }

    // -------------------------------------------------------------------------
    // Receive loop
    // -------------------------------------------------------------------------

    private void receiveLoop() {
        byte[] buffer = new byte[MAX_PACKET_SIZE];
        DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
        while (running) {
            try {
                socket.receive(packet);
                processReceivedPacket(packet);
            } catch (SocketTimeoutException e) {
                // Expected
            } catch (IOException e) {
                if (running) {
                    System.out.println("Error in receive loop");
                }
            }
        }
    }

    public void processReceivedPacket(DatagramPacket packet) {
        resetLock.readLock().lock();
        try {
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

            Message message = Message.deserialize(data);

            lastHeartbeat.put(message.getSenderId(), System.currentTimeMillis());

            if (message instanceof DHMessage || message instanceof PayloadMessage) {
                PublicKey publicKey = systemConfig.getPublicKeys().get(message.getSenderId());
                if (publicKey == null) {
                    System.out.println("Public key non existent with " + message.getSenderId());
                    return;
                }
                if (!CryptoUtils.verify(data, integrityCheck, publicKey)) {
                    System.out.println("❌ Invalid DS from " + message.getSenderId());
                    return;
                }
            } else {
                if (message.getSenderId().equals(systemConfig.getLocalId())) {
                    System.out.println("🚨 WARNING: Impersonation attempt detected: message claims to be from self, dropping.");
                    return;
                }
                SecretKey symmetricKey = systemConfig.getSymmetricKeys().get(message.getSenderId());
                if (symmetricKey == null) {
                    // Key cleared by reset — drop the message; it will be retransmitted
                    // once the new DH exchange completes.
                    System.out.println("Shared key not established yet with " + message.getSenderId() + " (key refresh in progress?)");
                    return;
                }
                if (!CryptoUtils.verify(data, symmetricKey, integrityCheck)) {
                    System.out.println("❌ Invalid HMAC from " + message.getSenderId());
                    return;
                }
            }

            MessageKey key = new MessageKey(message.getSenderId(), message.getSequenceNumber());
            if (deliveredMessages.containsKey(key)) {
                System.out.println("🔄 Duplicate message detected: " + key);
                if (!(message instanceof AcknowledgmentMessage) &&
                        !(message instanceof DHMessage && ((DHMessage) message).getDHType() == DHMessageType.ACK_DH))
                    sendAck(message.getSenderId(), message.getSequenceNumber());
                return;
            }

            deliveredMessages.put(key, System.currentTimeMillis());

            if (!(message instanceof AcknowledgmentMessage) &&
                    !(message instanceof DHMessage && ((DHMessage) message).getDHType() == DHMessageType.ACK_DH))
                sendAck(message.getSenderId(), message.getSequenceNumber());

            receiveQueue.offer(new ReceivedMessage(message, systemConfig.getProcessId(message.getSenderId())));

        } catch (Exception e) {
            System.out.println("Error processing packet: " + e);
        } finally {
            resetLock.readLock().unlock();
        }
    }

    // -------------------------------------------------------------------------
    // Processing loop
    // -------------------------------------------------------------------------

    private void processingLoop() {
        while (running) {
            try {
                ReceivedMessage received = receiveQueue.poll(100, TimeUnit.MILLISECONDS);
                if (received != null) {
                    if (received.message instanceof AcknowledgmentMessage) {
                        handleAck(received.message);
                    } else if (received.message instanceof DHMessage) {
                        if (((DHMessage) received.message).getDHType() == DHMessageType.ACK_DH)
                            handleAck(received.message);
                        dhManager.handleDHMessage((DHMessage) received.message);
                    } else {
                        messageHandler.onMessage(received.message, received.sender);
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private void handleAck(Message ackMessage) {
        long ackedSeq;
        try {
            ackedSeq = ((AcknowledgmentMessage) ackMessage).getAckedSequenceNumber();
        } catch (Exception e) {
            ackedSeq = ((DHMessage) ackMessage).getAckedSequenceNumber();
        }

        String senderId = ackMessage.getSenderId();
        Map<String, PendingMessage> innerMap = pendingMessages.get(ackedSeq);
        if (innerMap == null) return;

        PendingMessage pending = innerMap.get(senderId);
        if (pending == null) return;

        pending.acked = true;
        innerMap.remove(senderId);
    }

    // -------------------------------------------------------------------------
    // Retransmission / failure detection / cleanup
    // -------------------------------------------------------------------------

    private void startRetransmissionChecker() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                checkRetransmissions();
            } catch (Exception e) {
                System.out.println("Error in retransmission checker");
            }
        }, systemConfig.getRetransmitTimeoutMs(), systemConfig.getRetransmitTimeoutMs() / 2, TimeUnit.MILLISECONDS);
    }

    public void checkRetransmissions() {
        resetLock.readLock().lock();
        try {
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
                        } catch (IOException e) {
                            System.out.println("Retransmission failed for seq=" + seq + " process=" + processId);
                        }
                    }
                }

                if (innerMap.isEmpty()) {
                    outerIter.remove();
                }
            }
        } finally {
            resetLock.readLock().unlock();
        }
    }

    private void startFailureDetector() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                checkFailures();
            } catch (Exception e) {
                System.out.println("Error in failure detector");
            }
        }, systemConfig.getFailureDetectionTimeoutMs(), systemConfig.getFailureDetectionTimeoutMs() / 2, TimeUnit.MILLISECONDS);
    }

    public void checkFailures() {
        long now = System.currentTimeMillis();
        for (Map.Entry<String, Long> entry : lastHeartbeat.entrySet()) {
            String peerId = entry.getKey();
            long lastSeen = entry.getValue();
            if (!peerId.equals(systemConfig.getLocalId()) &&
                    now - lastSeen > systemConfig.getFailureDetectionTimeoutMs()) {
                System.out.println("⚠️ Peer " + peerId + " suspected faulty (last seen " +
                        (now - lastSeen) + "ms ago)");
            }
        }
    }

    private void startCleanupTask() {
        scheduler.scheduleAtFixedRate(() -> {
            try {
                cleanupDeliveredMessages();
            } catch (Exception e) {
                System.out.println("Error in cleanup");
            }
        }, CLEANUP_INTERVAL_MS, CLEANUP_INTERVAL_MS, TimeUnit.MILLISECONDS);
    }

    private void cleanupDeliveredMessages() {
        long cutoff = System.currentTimeMillis() - 20000;
        deliveredMessages.entrySet().removeIf(entry -> entry.getValue() < cutoff);

        if (deliveredMessages.size() > MAX_DELIVERED_TRACK_SIZE) {
            deliveredMessages.entrySet().stream()
                    .sorted(Map.Entry.comparingByValue())
                    .limit(deliveredMessages.size() / 10)
                    .forEach(entry -> deliveredMessages.remove(entry.getKey()));
        }
    }

    // -------------------------------------------------------------------------
    // DH helpers
    // -------------------------------------------------------------------------

    public void diffieHellmanReplica() {
        System.out.println("Starting DH exchanges with other peers");
        dhManager.startExchangesWithOtherPeers();

        // Wait until we have symmetric keys with all alive peers (excluding self).
        // We snapshot the target count once so it can't shift during the wait.
        int target = getAlivePeersCount();
        while (getSymmetricKeysForPeersCount() < target) {
            try { 
                Thread.sleep(100); 
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        System.out.println("DH complete with all alive peers");
        dhManager.resetDHStatesForPeers();
    }

    public void diffieHellmanClient() {
        dhManager.startExchangesWithAllPeers();
        while (systemConfig.getSymmetricKeys().size() < systemConfig.getQuorumSize()) {
            try { Thread.sleep(100); } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    // -------------------------------------------------------------------------
    // Key-refresh reset  —  the only method that takes the write lock
    // -------------------------------------------------------------------------

    /**
     * Clears all peer-related send/receive state so a fresh DH exchange can be
     * performed.  Holds the write lock so that no send, receive, or retransmit
     * operation can race with the wipe.
     */
    public void resetForKeyRefresh() {
        resetLock.writeLock().lock();
        try {
            deliveredMessages.keySet().removeIf(
                    key -> systemConfig.isPeer(key.senderId) && !key.senderId.equals(systemConfig.getLocalId()));
        } finally {
            resetLock.writeLock().unlock();
        }
    }

    /**
     * Drops all pending messages destined for peers. Called after a key-refresh
     * DH exchange completes so that pre-refresh messages (whose HMACs were
     * computed with the old key) are never retransmitted again.
     */
    public void clearPendingMessagesForPeers() {
        resetLock.writeLock().lock();
        try {
            Iterator<Map.Entry<Long, Map<String, PendingMessage>>> outerIter =
                    pendingMessages.entrySet().iterator();
            while (outerIter.hasNext()) {
                Map.Entry<Long, Map<String, PendingMessage>> outerEntry = outerIter.next();
                outerEntry.getValue().keySet().removeIf(
                        destId -> systemConfig.isPeer(destId));
                if (outerEntry.getValue().isEmpty()) outerIter.remove();
            }
        } finally {
            resetLock.writeLock().unlock();
        }
    }

    // -------------------------------------------------------------------------
    // Misc helpers
    // -------------------------------------------------------------------------

    public long getNextSequenceNumber(String destinationId) {
        return nextSeqNumbers.computeIfAbsent(destinationId, k -> new AtomicLong(0)).incrementAndGet();
    }

    public int getSymmetricKeysForPeersCount() {
        int count = 0;
        for (String peerId : systemConfig.getPeers().keySet()) {
            if (!peerId.equals(systemConfig.getLocalId()) && systemConfig.hasSymmetricKey(peerId)) {
                count++;
            }
        }
        return count;
    }

    public int getAlivePeersCount() {
        long now = System.currentTimeMillis();
        int count = 0;
        for (String peerId : systemConfig.getPeers().keySet()) {
            if (!peerId.equals(systemConfig.getLocalId())) {
                Long lastSeen = lastHeartbeat.get(peerId);
                if (lastSeen != null && (now - lastSeen) <= systemConfig.getFailureDetectionTimeoutMs()) {
                    count++;
                }
            }
        }
        return count;
    }

    public void close() {
        running = false;
        if (receiverThread != null) receiverThread.interrupt();
        if (processorThread != null) processorThread.interrupt();
        scheduler.shutdownNow();
        executor.shutdownNow();
        dhManager.shutdown();
        socket.close();
        try {
            if (!executor.awaitTermination(2, TimeUnit.SECONDS))
                System.out.println("Executor did not terminate");
            if (!scheduler.awaitTermination(2, TimeUnit.SECONDS))
                System.out.println("Scheduler did not terminate");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        System.out.println("AuthenticatedPerfectLink closed");
    }

    // Getters
    public ProcessId getLocalProcess() { return systemConfig.getLocalProcess(); }
    public Map<String, ProcessId> getPeers() { return Collections.unmodifiableMap(systemConfig.getPeers()); }
    public boolean isRunning() { return running; }
    public DHManager getDHManager() { return dhManager; }
}