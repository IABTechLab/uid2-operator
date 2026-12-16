package com.uid2.operator.startup;

import com.uid2.operator.Const;
import io.vertx.core.json.JsonObject;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;

public final class AzureSkr {
    private static final int MAX_ATTEMPTS = 15;

    @FunctionalInterface
    interface Connect {
        void attempt() throws IOException;
    }

    @FunctionalInterface
    interface Sleep {
        void millis(long delay) throws InterruptedException;
    }

    private AzureSkr() {
    }

    public static void awaitReady(JsonObject config) throws InterruptedException {
        awaitReady(config, AzureSkr::connect, Thread::sleep);
    }

    static void awaitReady(JsonObject config, Connect connect, Sleep sleep) throws InterruptedException {
        if (EnclavePlatform.fromConfig(config.getString(Const.Config.EnclavePlatformProp)) != EnclavePlatform.AZURE_CC) return;

        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            try {
                connect.attempt();
                return;
            } catch (IOException e) {
                if (attempt == MAX_ATTEMPTS) {
                    throw new IllegalStateException("SKR sidecar not ready after " + MAX_ATTEMPTS + " attempts", e);
                }
                sleep.millis(attempt * 1000L);
            }
        }
    }

    private static void connect() throws IOException {
        try (var socket = new Socket()) {
            socket.connect(new InetSocketAddress("localhost", 9000), 5000);
        }
    }
}
