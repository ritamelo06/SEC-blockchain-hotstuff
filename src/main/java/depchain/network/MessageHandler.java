package depchain.network;

/**
 * Callback interface for receiving messages.
 * Upper layers implement this to handle incoming messages.
 */
public interface MessageHandler {
    /**
     * Called when a message is received and authenticated
     * @param message The received message
     * @param sender The process that sent the message
     */
    void onMessage(Message message, ProcessId sender);
    
    /**
     * Called when a message send fails after all retries
     * @param message The message that failed
     * @param destination The intended recipient
     * @param reason Failure reason
     */
    void onSendFailure(Message message, ProcessId destination, String reason);
    
    /**
     * Called when a peer is suspected to be faulty
     * @param peerId The suspected process
     * @param lastSeen Time of last successful communication
     */
    void onPeerSuspected(String peerId, long lastSeen);
}