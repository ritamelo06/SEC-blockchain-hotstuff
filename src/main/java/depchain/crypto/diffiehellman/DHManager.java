package depchain.crypto.diffiehellman;

import depchain.config.SystemConfig;
import depchain.network.AuthenticatedPerfectLink;
import depchain.network.ProcessId;

import javax.crypto.SecretKey;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

public class DHManager {
    private static final Logger LOGGER = Logger.getLogger(DHManager.class.getName());
    
    private final SystemConfig systemConfig;
    private final AuthenticatedPerfectLink link;
    private final Map<String, DHState> dhStates = new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(1);
    private final int dhTimeoutMs;

    public DHManager(SystemConfig systemConfig, AuthenticatedPerfectLink link) {
        this.systemConfig = systemConfig;
        this.link = link;
        this.dhTimeoutMs = systemConfig.getDhTimeoutMs(); 

        for (String peerId : systemConfig.getPeers().keySet()) {
            if (peerId != systemConfig.getLocalId()) {
                try {
                    dhStates.put(peerId, new DHState(peerId));
                } catch (NoSuchAlgorithmException e) {
                    LOGGER.severe("Failed to create DHState for peer " + peerId);
                }
            }
        }
        // control timeouts
        //scheduler.scheduleAtFixedRate(this::checkTimeouts, dhTimeoutMs, dhTimeoutMs, TimeUnit.MILLISECONDS);
    }

    public void startExchangeWithPeer(String peerId) {
        DHState state = dhStates.get(peerId);

        // check if peer unknown or DH already done
        if (state == null || state.isComplete()) { 
            return; 
        }

        LOGGER.info("Starting DH exchange with peer " + peerId);

        try {
            DHMessage helloMsg = new DHMessage(
                    systemConfig.getLocalId(),
                    DHMessage.DHMessageType.HELLO,
                    state.getEphemeralPublicKey(),  // send ephemeral public key to peer
                    systemConfig.getPrivateKey()    // private key to sign  DHMessage
            );
            link.send(helloMsg, systemConfig.getPeers().get(peerId));
        } 
        catch (Exception e) {
            LOGGER.severe("Failed to create DHMessage for peer " + peerId + ":" + e.getMessage());
            state.reset();
        }
    }

    public void handleDHMessage(DHMessage msg, ProcessId sender) {
        String senderId = sender.getId();
        DHState state = dhStates.get(senderId);

        if (state == null) { 
            LOGGER.warning("Received DH message from unknown peer: " + senderId);
            return; 
        }

        switch (msg.getDHType()) {
            case HELLO:
                handleHelloMsg(senderId, msg);
                break;
            case PUBLIC_KEY:
                handlePublicKeyMsg(senderId, msg);
                break;
        }
    }

    private void handleHelloMsg(String senderId, DHMessage msg) {
        DHState state = dhStates.get(senderId);
        
        try {
            // Verify signature
            PublicKey senderPublicKey = systemConfig.getPublicKeys().get(senderId);
            if (!msg.verifySignature(senderPublicKey)) {
                LOGGER.warning("Invalid signature on HELLO from " + senderId);
                return;  // reject
            }

            // Store peer´s ephemeral key received from HELLO           
            PublicKey peerPublicKey = msg.getPublicKey();
            state.setPeerPublicKey(peerPublicKey.getEncoded());
            LOGGER.info("Received HELLO from " + senderId + " with public key");

            // Send back our PUBLIC_KEY in response
            DHMessage pubKeyMsg = new DHMessage(
                    systemConfig.getLocalId(),
                    DHMessage.DHMessageType.PUBLIC_KEY,
                    state.getEphemeralPublicKey(),   // send ephemeral public key to peer
                    systemConfig.getPrivateKey()     // private key to sign  DHMessage
            );
            link.send(pubKeyMsg, systemConfig.getPeers().get(senderId));
            LOGGER.info("Sent PUBLIC_KEY to " + senderId);
            
            // Compute symmetric key if we already have both public keys
            computeSecretIfReady(senderId);
            
        } catch (Exception e) {
            LOGGER.severe("Error handling HELLO from " + senderId + ": " + e.getMessage());
            state.reset();
        }
    }

    private void handlePublicKeyMsg(String senderId, DHMessage msg) {
        DHState state = dhStates.get(senderId);
        
        try {
            // Verify signature
            PublicKey senderPublicKey = systemConfig.getPublicKeys().get(senderId);
            if (!msg.verifySignature(senderPublicKey)) {
                LOGGER.warning("Invalid signature on PUBLIC_KEY from " + senderId);
                return;  // reject
            }
            
            // Store peer´s ephemeral key
            PublicKey peerPublicKey = msg.getPublicKey();
            state.setPeerPublicKey(peerPublicKey.getEncoded());
            LOGGER.info("Received PUBLIC_KEY from " + senderId);
            
            // Compute symmetric key if we already have both public keys
            computeSecretIfReady(senderId);
            
        } catch (Exception e) {
            LOGGER.severe("Error handling PUBLIC_KEY from " + senderId + ": " + e.getMessage());
            state.reset();
        }
    }

    private void computeSecretIfReady(String peerId) {
        DHState state = dhStates.get(peerId);
        if (state.hasPeerPublicKey() && !state.isComplete()) {
            try {
                SecretKey sharedSecret = state.computeSharedSecret();
                systemConfig.setSymmetricKey(peerId, sharedSecret);  // register shared key in systemConfig
                LOGGER.info("DH completed with peer " + peerId);
            } catch (Exception e) {
                LOGGER.severe("Failed to compute shared secret with peer " + peerId + ": " + e.getMessage());
                state.reset();
                scheduler.schedule(() -> startExchangeWithPeer(peerId), 5, TimeUnit.SECONDS);
            }
        }
    }

    // private void checkTimeouts() {
    //     for (Map.Entry<Integer, DHState> entry : dhStates.entrySet()) {
    //         int peerId = entry.getKey();
    //         DHState state = entry.getValue();
    //         if (state.hasTimedOut(dhTimeoutMs) && !state.isComplete()) {
    //             LOGGER.warning("DH with peer " + peerId + " timed out. Restarting.");
    //             state.reset();
    //             startExchangeWithPeer(peerId);
    //         }
    //     }
    // }

    public void startExchangesWithAllPeers() {
        
        for (String peerId : dhStates.keySet()) {

            // if DH hasn't been done for a peer with lower Id
            if (!systemConfig.hasSymmetricKey(peerId) && 
            Integer.valueOf(peerId.charAt(1)) < Integer.valueOf(systemConfig.getLocalId().charAt(1))) {

                startExchangeWithPeer(peerId);
            }
        }
    }

    public void shutdown() {
        scheduler.shutdownNow();
    }
}