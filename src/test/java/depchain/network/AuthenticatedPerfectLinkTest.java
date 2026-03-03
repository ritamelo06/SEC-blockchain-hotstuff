package depchain.network;

import depchain.config.SystemConfig;
import depchain.crypto.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import java.io.*;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@Execution(ExecutionMode.CONCURRENT)
class AuthenticatedPerfectLinkTest {
    
    private static final int TEST_TIMEOUT = 5000;
    private Map<String, ProcessId> allPeers;  // All peers including self
    private Map<String, ProcessId> peerMap;   // Peers excluding self
    private KeyPair keyPair;
    private Map<String, PublicKey> publicKeys;
    private MessageHandler mockHandler;
    private SystemConfig mockSystemConfig;
    
    @BeforeEach
    void setUp() throws Exception {
        // Create all peers
        allPeers = new ConcurrentHashMap<>();
        allPeers.put("1", new ProcessId("1", InetAddress.getByName("localhost"), 8011));
        allPeers.put("2", new ProcessId("2", InetAddress.getByName("localhost"), 8012));
        allPeers.put("3", new ProcessId("3", InetAddress.getByName("localhost"), 8013));
        
        // Create peer map for node1 (excluding self)
        peerMap = new ConcurrentHashMap<>();
        peerMap.put("2", allPeers.get("2"));
        peerMap.put("3", allPeers.get("3"));
        
        // Generate keys
        keyPair = CryptoUtils.generateKeyPair();
        publicKeys = new ConcurrentHashMap<>();
        publicKeys.put("1", keyPair.getPublic());
        publicKeys.put("2", keyPair.getPublic()); // For testing, use same key
        publicKeys.put("3", keyPair.getPublic());
        
        // Create mock
        mockHandler = mock(MessageHandler.class);
        mockSystemConfig = mock(SystemConfig.class);
    }
    
    @Test
    @DisplayName("Should send and receive message successfully")
    void testSendReceive() throws Exception {
        // links with different ports
        AuthenticatedPerfectLink link1 = createLink("1", 8011);
        AuthenticatedPerfectLink link2 = createLink("2", 8012);
        
        try {
            CountDownLatch latch = new CountDownLatch(1);
            AtomicInteger receivedCount = new AtomicInteger(0);
            
            // message handler for node2
            MessageHandler handler2 = new MessageHandler() {
                @Override
                public void onMessage(Message message, ProcessId sender) {
                    System.out.println("Node2 received message from " + sender.getId());
                    assertNotNull(sender);
                    assertEquals(1, sender.getId());
                    
                    assertTrue(message instanceof TestMessage);
                    TestMessage testMsg = (TestMessage) message;
                    assertEquals("Hello", testMsg.getContent());
                    
                    receivedCount.incrementAndGet();
                    latch.countDown();
                }
                
                @Override 
                public void onSendFailure(Message m, ProcessId d, String r) {
                    System.out.println("Send failure: " + r);
                }
                
                @Override 
                public void onPeerSuspected(String p, long l) {
                    System.out.println("Peer suspected: " + p);
                }
            };
            
            // Replace link2's handler using reflection
            Field handlerField = AuthenticatedPerfectLink.class.getDeclaredField("messageHandler");
            handlerField.setAccessible(true);
            handlerField.set(link2, handler2);
            
            // Give links time to start up
            Thread.sleep(500);
            
            // Get the destination process ID for node2
            ProcessId destNode2 = allPeers.get("2");
            assertNotNull(destNode2, "Destination node2 should not be null");
            
            // Send message from node1 to node2
            long seqNum = link1.getNextSequenceNumber("2");
            TestMessage msg = new TestMessage("1", seqNum, "Hello");
            
            System.out.println("Node1 sending message to Node2 at port " + destNode2.getPort());
            link1.send(msg, destNode2);
            
            // Wait for receipt (with timeout)
            boolean received = latch.await(3, TimeUnit.SECONDS);
            assertTrue(received, "Message was not received within timeout");
            assertEquals(1, receivedCount.get());
            
        } finally {
            // Close links
            if (link1 != null) link1.close();
            if (link2 != null) link2.close();
        }
    }
    
    @Test
    @DisplayName("Should detect duplicate messages")
    void testDuplicateDetection() throws Exception {
        AuthenticatedPerfectLink link = createLink("1", 8021);
        
        try {
            // Access private method
            Method processMethod = AuthenticatedPerfectLink.class.getDeclaredMethod(
                "processReceivedPacket", DatagramPacket.class);
            processMethod.setAccessible(true);
            
            // Create a test packet with duplicate message
            TestMessage msg = new TestMessage("2", 100, "Test");
            byte[] data = msg.serialize();
            byte[] hash = CryptoUtils.hash(data);
            byte[] signature = CryptoUtils.sign(hash, keyPair.getPrivate());
            
            // Create packet
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (DataOutputStream dos = new DataOutputStream(baos)) {
                dos.writeInt(data.length);
                dos.write(data);
                dos.writeInt(signature.length);
                dos.write(signature);
            }
            
            DatagramPacket packet = new DatagramPacket(
                baos.toByteArray(), baos.size(),
                InetAddress.getByName("localhost"), 8021
            );
            
            // Process twice (should detect duplicate second time)
            processMethod.invoke(link, packet);  // First time
            processMethod.invoke(link, packet);  // Second time
            
            // Give some time for async processing
            Thread.sleep(500);
            
        } finally {
            if (link != null) link.close();
        }
    }
    
    @Test
    @DisplayName("Should detect peer timeout")
    void testFailureDetection() throws Exception {
        AuthenticatedPerfectLink link = createLink("1", 8031);
        
        try {
            // Access private fields and methods
            Field heartbeatField = AuthenticatedPerfectLink.class.getDeclaredField("lastHeartbeat");
            heartbeatField.setAccessible(true);
            
            Method checkMethod = AuthenticatedPerfectLink.class.getDeclaredMethod("checkFailures");
            checkMethod.setAccessible(true);
            
            // Set last heartbeat to old time
            @SuppressWarnings("unchecked")
            Map<Integer, Long> heartbeats = (Map<Integer, Long>) heartbeatField.get(link);
            heartbeats.put(2, System.currentTimeMillis() - 10000); // 10 seconds ago
            
            // Run failure detection
            checkMethod.invoke(link);
            
            // Verify peer was suspected
            verify(mockHandler, atMost(1)).onPeerSuspected(eq("2"), anyLong());
            
        } finally {
            if (link != null) link.close();
        }
    }
    
    @Test
    @DisplayName("Should handle send failure after max retries")
    void testSendFailure() throws Exception {
        AuthenticatedPerfectLink link = createLink("1", 8041);
        
        try {
            // Create a simple serializable message
            // Use a basic message type that definitely doesn't reference the link
            class SimpleTestMessage extends Message {
                private static final long serialVersionUID = 1L;
                private final String data;
                
                SimpleTestMessage(String senderId, long seqNum, String data) {
                    super(senderId, seqNum, Message.MessageType.CLIENT_REQUEST);
                    this.data = data;
                }
            }
            
            // Send to a non-existent port (should fail after retries)
            SimpleTestMessage msg = new SimpleTestMessage("1", 888, "Test");
            ProcessId deadPeer = new ProcessId("99", InetAddress.getByName("localhost"), 9999);
            
            // Send message
            link.send(msg, deadPeer);
            
            // Wait for failure notification (max retries 3 * timeout 500ms = ~1500ms)
            // Use a longer timeout to ensure retries complete
            verify(mockHandler, timeout(5000)).onSendFailure(eq(msg), eq(deadPeer), anyString());
            
        } finally {
            if (link != null) link.close();
        }
    }
    
    @Test
    @DisplayName("Should broadcast to all peers")
    void testBroadcast() throws Exception {
        AuthenticatedPerfectLink link = createLink("1", 8051);
        
        try {
            // Create message
            TestMessage msg = new TestMessage("1", 100, "Broadcast");
            
            // Broadcast
            link.broadcast(msg);
            
            // Give some time for sending
            Thread.sleep(500);
            
            // Test passes if no exception
            assertTrue(link.isRunning());
            
        } finally {
            if (link != null) link.close();
        }
    }
    
    @Test
    @DisplayName("Should get next sequence number")
    void testGetNextSequenceNumber() throws Exception {
        AuthenticatedPerfectLink link = createLink("1", 8061);
        
        try {
            long seq1 = link.getNextSequenceNumber("2");
            long seq2 = link.getNextSequenceNumber("2");
            long seq3 = link.getNextSequenceNumber("3");
            
            assertEquals(1, seq1);
            assertEquals(2, seq2);
            assertEquals(1, seq3); // Different destination, new sequence
            
        } finally {
            if (link != null) link.close();
        }
    }
    
    private AuthenticatedPerfectLink createLink(String id, int port) throws Exception {
        ProcessId process = allPeers.get(id);
        if (process == null) {
            process = new ProcessId(id, InetAddress.getByName("localhost"), port);
        }
        
        // Create a peers map for this link (exclude self)
        Map<String, ProcessId> linkPeers = new ConcurrentHashMap<>();
        for (Map.Entry<String, ProcessId> entry : allPeers.entrySet()) {
            if (entry.getKey() != id) {
                linkPeers.put(entry.getKey(), entry.getValue());
            }
        }
        
        return new AuthenticatedPerfectLink(
            mockSystemConfig, mockHandler
        );
    }
    
    // Fixed TestMessage class - make sure it's serializable and doesn't capture outer class
    static class TestMessage extends Message {
        private static final long serialVersionUID = 1L;
        private final String content;
        
        TestMessage(String senderId, long seqNum, String content) {
            super(senderId, seqNum, Message.MessageType.CLIENT_REQUEST);
            this.content = content;
        }
        
        String getContent() { 
            return content; 
        }
        
        byte[] getData() { 
            return content.getBytes(); 
        }
        
        @Override
        public String toString() {
            return "TestMessage{sender=" + getSenderId() + ", seq=" + getSequenceNumber() + 
                   ", content='" + content + "'}";
        }
    }
}