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
}