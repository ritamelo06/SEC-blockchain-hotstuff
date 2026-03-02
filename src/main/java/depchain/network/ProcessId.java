package depchain.network;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Objects;

/**
 * Process identifier with network address and ID.
 * Identifies each node in the system.
 */
public class ProcessId {
    private final String id;
    private final InetAddress address;
    private final int port;
    
    public ProcessId(String id, InetAddress address, int port) {
        this.id = id;
        this.address = address;
        this.port = port;
    }
    
    public String getId() { return id; }
    public InetAddress getAddress() { return address; }
    public int getPort() { return port; }
    
    /**
     * Get socket address for network connections
     */
    public InetSocketAddress getSocketAddress() {
        return new InetSocketAddress(address, port);
    }
    
    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ProcessId processId = (ProcessId) o;
        return id == processId.id;
    }
    
    @Override
    public int hashCode() {
        return Objects.hash(id);
    }
    
    @Override
    public String toString() {
        return String.format("ProcessId[id=%d, %s:%d]", id, address.getHostAddress(), port);
    }
}