package depchain.crypto.diffiehellman;

import java.util.Map;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public class DHManager {
    
    private final Map<Integer, PublicKey> peerPublicKeys;  // received public keys
    private final Map<Integer, SecretKey> establishedKeys;  // completed exchanges
    private final Map<Integer, Boolean> exchangeInProgress;  // prevent parallel exchanges
}