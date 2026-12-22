/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package software.amazon.encryption.s3;

import software.amazon.awssdk.services.s3.S3Client;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;

import software.amazon.smithy.java.server.Server;
import software.amazon.encryption.s3.service.S3ECTestServer;

public class S3ECJavaTestServer implements Runnable {
    static final int DEFAULT_PORT = 8094;

    private final URI endpoint;

    S3ECJavaTestServer(int port) {
        this.endpoint = URI.create("http://localhost:" + port);
    }

    /**
     * Starts the server on the port given as the first argument, or on 8094.
     * aws-crypto-tools-commons' orchestrator passes the port with
     * {@code ./gradlew runServer --args=<port>}.
     */
    public static void main(String[] args) {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : DEFAULT_PORT;
        new S3ECJavaTestServer(port).run();
    }

    @Override
    public void run() {
        // All the S3EC instances live here.
        // Obviously this can get messy in a real service.
        // Assume that the tests behave and don't induce weird race conditions.
        Map<String, S3Client> clientCache = new ConcurrentHashMap<>();
        Map<String, software.amazon.encryption.s3.materials.Keyring> keyringCache = new ConcurrentHashMap<>();

        Server server = Server.builder()
                .endpoints(endpoint)
                .addService(
                        S3ECTestServer.builder()
                                .addCreateClientOperation(new CreateClientOperationImpl(clientCache, keyringCache))
                                .addGetObjectOperation(new GetObjectOperationImpl(clientCache))
                                .addPutObjectOperation(new PutObjectOperationImpl(clientCache))
                                .addReEncryptOperation(new ReEncryptOperationImpl(clientCache))
                                .build())
                .build();
        System.out.println("Starting server...");
        server.start();
        try {
            Thread.currentThread().join();
        } catch (InterruptedException e) {
            System.out.println("Stopping server...");
            try {
                server.shutdown().get();
            } catch (InterruptedException | ExecutionException ex) {
                throw new RuntimeException(ex);
            }
        }
    }
}
