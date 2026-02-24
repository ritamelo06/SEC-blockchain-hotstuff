package depchain.network;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Objects;

/**
 * Process identifier with network address and ID.
 * Identifies each node in the system.
 */
public class ProcessId {
    private final int id;
    private final InetAddress address;
    private final int port;
    private final String name;
    
    public ProcessId(int id, InetAddress address, int port, String name) {
        this.id = id;
        this.address = address;
        this.port = port;
        this.name = name;
    }
    
    public ProcessId(int id, InetAddress address, int port) {
        this(id, address, port, "Node-" + id);
    }
    
    public int getId() { return id; }
    public InetAddress getAddress() { return address; }
    public int getPort() { return port; }
    public String getName() { return name; }
    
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
        return String.format("%s[id=%d, %s:%d]", name, id, address.getHostAddress(), port);
    }
}