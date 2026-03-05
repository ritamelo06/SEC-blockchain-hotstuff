package depchain.client;

import depchain.config.SystemConfig;
import depchain.network.AuthenticatedPerfectLink;
import depchain.network.Message;
import depchain.network.Message.MessageType;
import depchain.network.MessageHandler;
import depchain.network.PayloadMessage;
import depchain.network.ProcessId;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;

// TODO ??? Append and read (extra) commands need to be added.

public class Client {
    
    private static final Logger LOGGER = Logger.getLogger(Client.class.getName());

    private AuthenticatedPerfectLink link;
    private SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    private final List<PayloadMessage> replyStore = new ArrayList<>();
    private final List<byte[]> confirmedPayloads = new ArrayList<>();

    public Client(String id) {

        this.messageHandler = new MessageHandler() {
            @Override
            public void onMessage(Message message, ProcessId sender) {
                handleMessage((PayloadMessage)message, sender);
            }
        };

        try {
            this.systemConfig = new SystemConfig(id);
            this.link = new AuthenticatedPerfectLink(systemConfig, messageHandler);
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to initialize Client");
        }
    }

    public static void main(String[] args) {

        Client client = new Client(args[0]);
        client.start();
    }

    private void start() {

        link.diffieHellmanClient();

        BufferedReader reader = new BufferedReader(new InputStreamReader(System.in));

        while (true) {

            try {

                System.out.print("> ");
                String command = reader.readLine();

                if (command == null || command.trim().isEmpty()) continue;

                for (ProcessId pid : systemConfig.getPeers().values()) {
                    PayloadMessage payloadMessage = new PayloadMessage(systemConfig.getLocalId(), command.getBytes());
                    link.send(payloadMessage, pid);
                }

            } catch (IOException e) {
                e.printStackTrace();
            }            
        }
    }

    private void handleMessage(PayloadMessage message, ProcessId sender) {
        // client already receives ACKS (handled by APL) and DHMessages (handled by DHManager)
        switch (message.getType()) {
            case CLIENT_REPLY:
                synchronized (replyStore) {
                    byte[] incomingPayload = message.getPayload();

                    boolean alreadyConfirmed = confirmedPayloads.stream()
                        .anyMatch(p -> Arrays.equals(p, incomingPayload));
                    if (alreadyConfirmed) break;

                    // Count how many replies with this exact payload we already have
                    long existingCount = replyStore.stream()
                            .filter(msg -> Arrays.equals(msg.getPayload(), incomingPayload))
                            .count();

                    // Only store if we haven't yet reached f + 1 replies for this payload
                    if (existingCount < systemConfig.getFaultyPeers()) {
                        replyStore.add(message);
                    } else { // this one is the f + 1 nth reply message
                        confirmedPayloads.add(incomingPayload);
                        System.out.println("Command confirmed by f + 1 peers: " + new String(incomingPayload));
                    }
                }
                break;
        }
    }
}
