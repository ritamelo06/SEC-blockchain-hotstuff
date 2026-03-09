package depchain.crypto.diffiehellman;

import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.crypto.SecretKey;

import depchain.config.SystemConfig;
import depchain.network.AuthenticatedPerfectLink;

public class DHManager {

    private final SystemConfig systemConfig;
    private final AuthenticatedPerfectLink link;
    private final Map<String, DHState> dhStates = new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(1);

    public DHManager(SystemConfig systemConfig, AuthenticatedPerfectLink link) {
        this.systemConfig = systemConfig;
        this.link = link;

        for (String peerId : systemConfig.getProcessIds().keySet()) {
            if (!peerId.equals(systemConfig.getLocalId())) {
                try {
                    dhStates.put(peerId, new DHState(peerId));
                } catch (NoSuchAlgorithmException e) {
                    System.out.println("Failed to create DHState for peer " + peerId);
                }
            }
        }
    }

    public void startExchangeWithPeer(String peerId) {
        DHState state = dhStates.get(peerId);

        if (state == null || state.isComplete()) {
            return;
        }

        try {
            DHMessage helloMsg = new DHMessage(
                    systemConfig.getLocalId(),
                    DHMessage.DHMessageType.HELLO,
                    state.getEphemeralPublicKey(),
                    systemConfig.getPrivateKey()
            );
            link.send(helloMsg, systemConfig.getPeers().get(peerId));
        } catch (Exception e) {
            System.out.println("Failed to create DHMessage for peer " + peerId + ": " + e.getMessage());
            state.reset();
        }
    }

    public void handleDHMessage(DHMessage msg) {
        String senderId = msg.getSenderId();
        DHState state = dhStates.get(senderId);

        if (state == null) {
            System.out.println("Received DH message from unknown peer: " + senderId);
            return;
        }

        switch (msg.getDHType()) {
            case HELLO:
                handleHelloMsg(senderId, msg);
                break;
            case PUBLIC_KEY:
                handlePublicKeyMsg(senderId, msg);
                break;
            case ACK_DH:
                handleDHAckMsg(senderId, msg);
                break;
        }
    }

    private void handleHelloMsg(String senderId, DHMessage msg) {
        DHState state = dhStates.get(senderId);

        try {
            state.reset();

            PublicKey peerPublicKey = msg.getPublicKey();
            state.setPeerPublicKey(peerPublicKey.getEncoded());

            link.sendAck(senderId, msg.getSequenceNumber());

            DHMessage pubKeyMsg = new DHMessage(
                    systemConfig.getLocalId(),
                    DHMessage.DHMessageType.PUBLIC_KEY,
                    state.getEphemeralPublicKey(),
                    systemConfig.getPrivateKey()
            );
            link.send(pubKeyMsg, systemConfig.getProcessId(senderId));

            computeSecretIfReady(senderId);

        } catch (Exception e) {
            System.out.println("Error handling HELLO from " + senderId + ": " + e.getMessage());
            state.reset();
        }
    }

    private void handlePublicKeyMsg(String senderId, DHMessage msg) {
        DHState state = dhStates.get(senderId);

        try {
            PublicKey peerPublicKey = msg.getPublicKey();
            state.setPeerPublicKey(peerPublicKey.getEncoded());

            link.sendAck(senderId, msg.getSequenceNumber());

            computeSecretIfReady(senderId);

        } catch (Exception e) {
            System.out.println("Error handling PUBLIC_KEY from " + senderId + ": " + e.getMessage());
            state.reset();
        }
    }

    private void handleDHAckMsg(String senderId, DHMessage msg) {
        DHState state = dhStates.get(senderId);

        try {
            computeSecretIfReady(senderId);
        } catch (Exception e) {
            System.out.println("Error handling DH_ACK from " + senderId + ": " + e.getMessage());
            state.reset();
        }
    }

    private void computeSecretIfReady(String peerId) {
        DHState state = dhStates.get(peerId);
        if (!state.hasPeerPublicKey() || state.isComplete()) {
            return;
        }
        try {
            SecretKey sharedSecret = state.computeSharedSecret();
            if (sharedSecret != null) {
                systemConfig.setSymmetricKey(peerId, sharedSecret);
                System.out.println("DH completed with peer " + peerId);
            }
        } catch (IllegalStateException e) {
            // State was reset between hasPeerPublicKey() check and computeSharedSecret() —
            // the peer will re-initiate or we will retry via startExchangeWithPeer().
            System.out.println("DH state was reset mid-computation for " + peerId + ", will retry");
            scheduler.schedule(() -> startExchangeWithPeer(peerId), 1, TimeUnit.SECONDS);
        } catch (Exception e) {
            System.out.println("Failed to compute shared secret with peer " + peerId + ": " + e.getMessage());
            state.reset();
            scheduler.schedule(() -> startExchangeWithPeer(peerId), 5, TimeUnit.SECONDS);
        }
    }

    public void startExchangesWithOtherPeers() {
        for (String peerId : dhStates.keySet()) {
            if (systemConfig.isPeer(peerId) && numericId(peerId) < numericId(systemConfig.getLocalId())) {
                startExchangeWithPeer(peerId);
            }
        }
    }

    public void startExchangesWithAllPeers() {
        for (String peerId : dhStates.keySet()) {
            if (systemConfig.isPeer(peerId)) {
                startExchangeWithPeer(peerId);
            }
        }
    }

    private static int numericId(String id) {
        return Integer.parseInt(id.substring(1));
    }

    /**
     * Resets DH states for all peers so a fresh exchange can be started.
     * Must be called *after* symmetric keys have been cleared in SystemConfig
     * and *before* startExchangesWithOtherPeers() is called again.
     */
    public void resetDHStatesForPeers() {
        for (String peerId : dhStates.keySet()) {
            if (systemConfig.isPeer(peerId)) {
                dhStates.get(peerId).reset();
            }
        }
    }

    public void shutdown() {
        scheduler.shutdownNow();
    }
}
