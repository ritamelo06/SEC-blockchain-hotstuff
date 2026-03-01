package depchain.network;

public class HeartbeatMessage extends Message {
    private static final long serialVersionUID = 1L;

    public HeartbeatMessage(int senderId, long sequenceNumber) {
        super(senderId, sequenceNumber, MessageType.HEARTBEAT);
    }
}