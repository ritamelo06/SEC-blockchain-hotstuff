package depchain.crypto;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.Properties;

import threshsig.Dealer;
import threshsig.GroupKey;
import threshsig.KeyShare;

/**
 * One-time setup utility that generates (k, l) threshold signature keys and
 * writes them to the keys directory so every replica can load its own share.
 *
 * Usage:  mvn exec:java -Dexec.mainClass=depchain.crypto.ThresholdKeySetup
 *
 * It reads src/main/resources/config.properties, derives k = 2*f+1 and
 * l = number of peers, runs the Dealer, then writes:
 *   <keysDir>/thresh_group.key        - serialized GroupKey (shared by all)
 *   <keysDir>/thresh_share_<id>.key   - serialized KeyShare per replica
 *
 * config.properties must also declare:
 *   key.thresh.group=thresh_group.key
 *   key.thresh.share.<id>=thresh_share_<id>.key
 */
public class ThresholdKeySetup {

    /** RSA modulus size used by the Dealer (512 is fast; use 1024+ for production). */
    private static final int KEY_SIZE = 1024;

    public static void main(String[] args) throws Exception {

        Properties props = new Properties();
        props.load(new FileInputStream("src/main/resources/config.properties"));

        String[] peerIds = props.getProperty("peers.ids").split(",");
        int l = peerIds.length;
        int f = Integer.parseInt(props.getProperty("n.faulty.peers"));
        int k = 2 * f + 1;   // quorum / threshold

        System.out.printf("Generating (%d, %d) threshold keys (keysize=%d)…%n", k, l, KEY_SIZE);

        Dealer dealer = new Dealer(KEY_SIZE);
        dealer.generateKeys(k, l);

        GroupKey gk      = dealer.getGroupKey();
        KeyShare[] shares = dealer.getShares();

        String keysDir = props.getProperty("keys.dir");
        new File(keysDir).mkdirs();

        // Save GroupKey
        String groupFile = keysDir + "thresh_group.key";
        try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(groupFile))) {
            oos.writeObject(gk);
        }
        System.out.println("Saved GroupKey → " + groupFile);

        // Save each KeyShare mapped to the corresponding peer ID
        // shares[0].getId()==1 → P1, shares[1].getId()==2 → P2, …
        for (int i = 0; i < l; i++) {
            String peerId    = peerIds[i].trim();
            String shareFile = keysDir + "thresh_share_" + peerId + ".key";
            try (ObjectOutputStream oos = new ObjectOutputStream(new FileOutputStream(shareFile))) {
                oos.writeObject(shares[i]);
            }
            System.out.printf("Saved KeyShare[%d] → %s%n", shares[i].getId(), shareFile);
        }

        System.out.println("Done. Add the following to config.properties if not already present:");
        System.out.println("  key.thresh.group=thresh_group.key");
        for (String pid : peerIds) {
            String id = pid.trim();
            System.out.printf("  key.thresh.share.%s=thresh_share_%s.key%n", id, id);
        }
    }

    // -------------------------------------------------------------------------
    // Reusable helpers for loading serialized objects at runtime
    // -------------------------------------------------------------------------

    public static GroupKey loadGroupKey(String path) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(path))) {
            return (GroupKey) ois.readObject();
        }
    }

    public static KeyShare loadKeyShare(String path) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(new FileInputStream(path))) {
            return (KeyShare) ois.readObject();
        }
    }
}
