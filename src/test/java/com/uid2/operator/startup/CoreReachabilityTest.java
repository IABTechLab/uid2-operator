package com.uid2.operator.startup;

import com.sun.net.httpserver.HttpServer;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.ServerSocket;

import static org.junit.jupiter.api.Assertions.*;

class CoreReachabilityTest {
    private static JsonObject config(int port) {
        return config("127.0.0.1", port);
    }

    private static JsonObject config(String host, int port) {
        return new JsonObject().put("enclave_platform", "aws-nitro")
                .put("core_attest_url", "http://" + host + ":" + port + "/attest");
    }

    @Test
    void anyHttpResponsePasses() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });
        server.start();
        try {
            assertDoesNotThrow(() -> CoreProbe.check(config(server.getAddress().getPort())));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void unreachableCoreFailsWithE06NamingTheResolvedAddress() throws Exception {
        int port;
        try (var socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        var error = assertThrows(StartupException.class, () -> CoreProbe.check(config("localhost", port)));
        assertTrue(error.getMessage().startsWith("E06: UID2ServicesUnreachableError"));
        assertTrue(error.getMessage().contains("127.0.0.1"), error.getMessage());
    }
}
