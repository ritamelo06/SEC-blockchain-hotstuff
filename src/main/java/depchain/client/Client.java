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
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.logging.Level;
import java.util.logging.Logger;

// TODO: Client should wait for f+1 identical responses  in append command!!!
// TODO: Append and read (extra) commands need to be added.
public class Client {
    
    private static final Logger LOGGER = Logger.getLogger(Client.class.getName());

    private AuthenticatedPerfectLink link;
    private SystemConfig systemConfig;
    private final MessageHandler messageHandler;

    private final Map<MessageType, BlockingQueue<Message>> messageStore = new EnumMap<>(MessageType.class);

    public Client(String id) {

        this.messageHandler = new MessageHandler() {
            @Override
            public void onMessage(Message message, ProcessId sender) {
                handleMessage(message, sender);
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

        runDiffieHellman();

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

    private void runDiffieHellman() {
        link.diffieHellmanClient();
    }

    private void handleMessage(Message message, ProcessId sender) {
        // client already receives ACKS (handled by APL) and DHMessages (handled by DHManager)
        switch (message.getType()) {
            case CLIENT_REPLY:
                handleClientReply((PayloadMessage)message, sender);
                break;
        }
    }

    private void handleClientReply(PayloadMessage message, ProcessId sender) {
        System.out.println("Received confirmation of command execution from " + sender.getId());
    }
}
