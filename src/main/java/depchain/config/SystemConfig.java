package depchain.config;

import depchain.network.ProcessId;
import depchain.crypto.CryptoUtils;

import java.io.*;
import java.net.InetAddress;
import java.security.*;
import java.util.*;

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

    public SystemConfig(int id) throws Exception {

        Properties props = new Properties(); 
        props.load(new FileInputStream("../../resources/config.properties"));

        this.peers = new HashMap<>();
        String[] peerIds = props.getProperty("peers.ids").split(",");
        for (String pidStr : peerIds) {
            int pid = Integer.parseInt(pidStr.trim());
            String host = props.getProperty("peer." + pid + ".host");
            int port = Integer.parseInt(props.getProperty("peer." + pid + ".port"));
            
            peers.put(pid, new ProcessId(pid, InetAddress.getByName(host), port));
        }
        
        // TODO load this correctly (they are not string, just paths to the keys)
        this.privateKey = CryptoUtils.stringToPrivateKey(
            props.getProperty("key.private." + id)
        );
        
        this.publicKeys = new HashMap<>();
        for (int pid : peers.keySet()) {
            String keyStr = props.getProperty("key.public." + pid);
            if (keyStr != null) {
                publicKeys.put(pid, CryptoUtils.stringToPublicKey(keyStr));
            }
        }
        
        this.localProcess = peers.get(id);

        this.retransmitTimeoutMs = Integer.parseInt(props.getProperty("retransmitTimeoutMs"));
        this.maxRetransmits = Integer.parseInt(props.getProperty("maxRetransmits"));
        this.heartbeatIntervalMs = Integer.parseInt(props.getProperty("heartbeatIntervalMs"));
        this.failureDetectionTimeoutMs = Integer.parseInt(props.getProperty("failureDetectionTimeoutMs"));
    }
    
    // Getters
    public int getLocalId() { return localProcess.getId(); }
    public ProcessId getLocalProcess() { return localProcess; }
    public Map<Integer, ProcessId> getPeers() { return peers; }
    public PrivateKey getPrivateKey() { return privateKey; }
    public Map<Integer, PublicKey> getPublicKeys() { return publicKeys; }
    public int getPort() { return localProcess.getPort(); }
    
    public int getRetransmitTimeoutMs() { return retransmitTimeoutMs; }
    public int getMaxRetransmits() { return maxRetransmits; }
    public int getHeartbeatIntervalMs() { return heartbeatIntervalMs; }
    public int getFailureDetectionTimeoutMs() { return failureDetectionTimeoutMs; }

    // Setters
    public void setSymmetricKeys(Map<Integer, SecretKey> symmetricKeys) {
        this.symmetricKeys = symmetricKeys;
    }

}