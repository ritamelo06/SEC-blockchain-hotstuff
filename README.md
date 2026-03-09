# Highly Dependable Systems

## DepChain

This project implements a Blockchain System using the Basic HotStuff consensus algorithm.

### Project Design
The design of our project is explained in depth in the submitted report.

### Demo and Testing

We implemented a testing interface to allow testing the threats and protections listed in the report.

The `launch.sh` script performs the setup for the tests.

The script takes 2 mandatory arguments (f, number of faulty processes and c, number of clients) and generates a `demo.properties` file containing all the basis information for correct initialization and behaviour of the replicas and clients.

Additionally, because the communications require public/private key pairs and threashold signature keys, this script generates them before starting the processes.

Finally, it opens 3f + 1 + c terminal windows: 2f + 1 correct replicas, f byzantine replicas and c clients.
For each f faulty processes the script also takes the fault to be tested in that replica ("impersonate:<target_id>", "higherQC", "crash", "fakeReply", "fakeProposal", "swapQC", "fakeClientRequest"). If no fault is passed for the replica, the system defaults to a replica of type "crash".

After all processes are running, the tests can be conducted by simply sending client resquests and observing the logs emitted by the correct replicas in response to the attack.

Usage examples for the script are in the beggining of the `launch.sh` file.