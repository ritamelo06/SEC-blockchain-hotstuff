package depchain.config;

import depchain.network.ProcessId;
import depchain.crypto.CryptoUtils;

import java.io.*;
import java.net.InetAddress;
import java.security.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.SecretKey;

public class SystemConfig {

    private final ProcessId localProcess;
    private final Map<Integer, ProcessId> peers;
    private final PrivateKey privateKey;
    private Map<Integer, SecretKey> symmetricKeys;
    private final Map<Integer, PublicKey> publicKeys;

    private final int retransmitTimeoutMs;
    private final int maxRetransmits;
    private final int heartbeatIntervalMs;
    private final int failureDetectionTimeoutMs;
    private final int dhTimeoutMs;

    private final int faultyPeers;
    private final int quorumSize;

    public SystemConfig(int id) throws Exception {

        Properties props = new Properties(); 
        props.load(new FileInputStream("src/main/resources/config.properties"));

        this.peers = new HashMap<>();
        String[] peerIds = props.getProperty("peers.ids").split(",");
        for (String pidStr : peerIds) {
            int pid = Integer.parseInt(pidStr.trim());
            String host = props.getProperty("peer." + pid + ".host");
            int port = Integer.parseInt(props.getProperty("peer." + pid + ".port"));
            
            peers.put(pid, new ProcessId(pid, InetAddress.getByName(host), port));
        }

        // TODO test if the paths are correct
        String keyDir = props.getProperty("keys.dir");
        this.privateKey = CryptoUtils.readRsaPrivateKey(keyDir + props.getProperty("key.private." + String.valueOf(id)));
        
        this.publicKeys = new HashMap<>();
        for (int pid : peers.keySet()) {
            publicKeys.put(pid, CryptoUtils.readRsaPublicKey(keyDir + props.getProperty("key.public." + String.valueOf(pid))));
        }
        
        this.localProcess = peers.get(id);

        this.retransmitTimeoutMs = Integer.parseInt(props.getProperty("retransmitTimeoutMs"));
        this.maxRetransmits = Integer.parseInt(props.getProperty("maxRetransmits"));
        this.heartbeatIntervalMs = Integer.parseInt(props.getProperty("heartbeatIntervalMs"));
        this.failureDetectionTimeoutMs = Integer.parseInt(props.getProperty("failureDetectionTimeoutMs"));
        this.dhTimeoutMs = Integer.parseInt(props.getProperty("dhTimeoutMs"));

        this.faultyPeers = Integer.parseInt(props.getProperty("n.faulty.peers"));
        this.quorumSize = 2 * this.faultyPeers + 1;
        this.symmetricKeys = new ConcurrentHashMap<>();
    }
    
    public boolean hasSymmetricKey(Integer peerId) {
        return symmetricKeys != null && symmetricKeys.containsKey(peerId);
    }

    // Getters
    public int getLocalId() { return localProcess.getId(); }
    public ProcessId getLocalProcess() { return localProcess; }
    public Map<Integer, ProcessId> getPeers() { return peers; }
    public PrivateKey getPrivateKey() { return privateKey; }
    public Map<Integer, PublicKey> getPublicKeys() { return publicKeys; }
    public Map<Integer, SecretKey> getSymmetricKeys() { return symmetricKeys; }
    public int getPort() { return localProcess.getPort(); }
    public int getQuorumSize() { return quorumSize; }
    
    public int getRetransmitTimeoutMs() { return retransmitTimeoutMs; }
    public int getMaxRetransmits() { return maxRetransmits; }
    public int getHeartbeatIntervalMs() { return heartbeatIntervalMs; }
    public int getFailureDetectionTimeoutMs() { return failureDetectionTimeoutMs; }
    public int getDhTimeoutMs() { return dhTimeoutMs; }

    // Setters
    public void setSymmetricKeys(Map<Integer, SecretKey> symmetricKeys) {
        this.symmetricKeys = symmetricKeys;
    }

    public void setSymmetricKey(int peerId, SecretKey key) {
        if (this.symmetricKeys == null) {
            this.symmetricKeys = new ConcurrentHashMap<>();
        }
        this.symmetricKeys.put(peerId, key);
    }
}