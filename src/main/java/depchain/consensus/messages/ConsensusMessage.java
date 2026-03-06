package depchain.consensus.messages;

import depchain.network.Message;

public abstract class ConsensusMessage extends Message {
    
    private static final long serialVersionUID = 1L;

    private final long viewNumber;

    public ConsensusMessage(String senderId, long viewNumber, MessageType type) {
        super(senderId, type);
        this.viewNumber = viewNumber;
    }

    public long getViewNumber() { return this.viewNumber; }
    public void setSenderId(String senderId) { super.setSenderId(senderId); }
}
