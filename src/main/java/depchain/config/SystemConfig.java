package depchain.config;

import java.io.FileInputStream;
import java.net.InetAddress;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.SecretKey;

import depchain.crypto.CryptoUtils;
import depchain.crypto.ThresholdKeySetup;
import depchain.network.ProcessId;
import depchain.threshsig.GroupKey;
import depchain.threshsig.KeyShare;

public class SystemConfig {

    private final ProcessId localProcess;
    private final Map<String, ProcessId> peers;
    private final Map<String, ProcessId> clients;
    private final PrivateKey privateKey;
    private Map<String, SecretKey> symmetricKeys;
    private final Map<String, Long> symmetricKeyTimestamps = new ConcurrentHashMap<>();
    private final Map<String, PublicKey> publicKeys;

    private final int retransmitTimeoutMs;
    private final int heartbeatIntervalMs;
    private final int failureDetectionTimeoutMs;

    private final int faultyPeers;
    private final int quorumSize;

    private KeyShare myKeyShare;
    private GroupKey groupKey;

    public SystemConfig(String id) throws Exception {

        Properties props = new Properties();
        try {
            props.load(new FileInputStream("src/main/resources/demo.properties"));
        } catch (Exception e) {
            props.load(new FileInputStream("src/main/resources/config.properties"));
        }

        this.faultyPeers = Integer.parseInt(props.getProperty("n.faulty.peers"));

        this.peers = new HashMap<>();
        String[] peerIds = props.getProperty("peers.ids").split(",");
        
        if (peerIds.length < 3 * this.faultyPeers + 1) 
            throw new Exception("Not enough total peers for the number of faulty peers.");
        
        for (String pid : peerIds) {

            String host = props.getProperty("peer." + pid + ".host");
            int port = Integer.parseInt(props.getProperty("peer." + pid + ".port"));
            
            peers.put(pid, new ProcessId(pid, InetAddress.getByName(host), port));
        }

        this.clients = new HashMap<>();
        String[] clientIds = props.getProperty("clients.ids").split(",");
        for (String cid : clientIds) {

            String host = props.getProperty("client." + cid + ".host");
            int port = Integer.parseInt(props.getProperty("client." + cid + ".port"));
            
            clients.put(cid, new ProcessId(cid, InetAddress.getByName(host), port));
        }
        
        String keyDir = props.getProperty("keys.dir");
        this.privateKey = CryptoUtils.readRsaPrivateKey(keyDir + props.getProperty("key.private." + id));
        
        this.publicKeys = new HashMap<>();
        for (String pid : peers.keySet()) {
            publicKeys.put(pid, CryptoUtils.readRsaPublicKey(keyDir + props.getProperty("key.public." + pid)));
        }
        for (String cid : clients.keySet()) {
            publicKeys.put(cid, CryptoUtils.readRsaPublicKey(keyDir + props.getProperty("key.public." + cid)));
        }

        this.localProcess = peers.get(id) == null ? clients.get(id) : peers.get(id);

        this.retransmitTimeoutMs = Integer.parseInt(props.getProperty("retransmitTimeoutMs"));
        this.heartbeatIntervalMs = Integer.parseInt(props.getProperty("heartbeatIntervalMs"));
        this.failureDetectionTimeoutMs = Integer.parseInt(props.getProperty("failureDetectionTimeoutMs"));

        this.quorumSize = 2 * this.faultyPeers + 1;
        this.symmetricKeys = new ConcurrentHashMap<>();

        if (isPeer(id)) {
            String shareFile = keyDir + props.getProperty("key.thresh.share." + id);
            String groupFile = keyDir + props.getProperty("key.thresh.group");
            this.myKeyShare = ThresholdKeySetup.loadKeyShare(shareFile);
            this.groupKey   = ThresholdKeySetup.loadGroupKey(groupFile);
        }
    }
    
    public boolean hasSymmetricKey(String peerId) {
        return symmetricKeys != null && symmetricKeys.containsKey(peerId);
    }

    // Getters
    public String getLocalId() { return localProcess.getId(); }
    public ProcessId getLocalProcess() { return localProcess; }
    public int getFaultyPeers() { return faultyPeers; }
    public Map<String, ProcessId> getPeers() { return peers; }
    public Map<String, ProcessId> getClients() { return clients; }
    public PrivateKey getPrivateKey() { return privateKey; }
    public Map<String, PublicKey> getPublicKeys() { return publicKeys; }
    public Map<String, SecretKey> getSymmetricKeys() { return symmetricKeys; }
    public int getPort() { return localProcess.getPort(); }
    public int getQuorumSize() { return quorumSize; }
    public ProcessId getProcessId(String id) {
        return getPeers().get(id) != null ? getPeers().get(id) : getClients().get(id);
    }
    public boolean isPeer(String id) {
        return getPeers().get(id) != null;
    }
    public boolean isClient(String id) {
        return getClients().get(id) != null;
    }
    public Map<String, ProcessId> getProcessIds() {
        Map<String, ProcessId> result = new HashMap<>(peers);
        result.putAll(clients);
        return result;
    }
    
    public KeyShare getMyKeyShare() { return myKeyShare; }
    public GroupKey getGroupKey()   { return groupKey; }

    public int getRetransmitTimeoutMs() { return retransmitTimeoutMs; }
    public int getHeartbeatIntervalMs() { return heartbeatIntervalMs; }
    public int getFailureDetectionTimeoutMs() { return failureDetectionTimeoutMs; }

    // Setters
    public void setSymmetricKeys(Map<String, SecretKey> symmetricKeys) {
        this.symmetricKeys = symmetricKeys;
    }

    public void setSymmetricKey(String peerId, SecretKey key) {
        if (this.symmetricKeys == null) {
            this.symmetricKeys = new ConcurrentHashMap<>();
        }
        this.symmetricKeys.put(peerId, key);
        this.symmetricKeyTimestamps.put(peerId, System.currentTimeMillis());
    }

    public void clearSymmetricKeysForPeers() {
        for (String peerId : peers.keySet()) {
            if (!peerId.equals(getLocalId())) {
                symmetricKeys.remove(peerId);
                symmetricKeyTimestamps.remove(peerId);
            }
        }
    }

    public void clearSymmetricKeysForPeersOlderThan(long beforeTimestamp) {
        for (String peerId : peers.keySet()) {
            if (!peerId.equals(getLocalId())) {
                Long ts = symmetricKeyTimestamps.get(peerId);
                if (ts == null || ts < beforeTimestamp) {
                    symmetricKeys.remove(peerId);
                    symmetricKeyTimestamps.remove(peerId);
                }
            }
        }
    }
}