package com.uid2.operator.startup;

import com.sun.net.httpserver.HttpServer;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class CoreReachabilityTest {
    @Test
    void coreProbeRetriesInvalidResponseAccepts404AndReportsUnreachableCore() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var requests = new AtomicInteger();
        var requestPath = new AtomicReference<String>();
        server.createContext("/", exchange -> {
            requestPath.set(exchange.getRequestURI().toString());
            exchange.sendResponseHeaders(requests.incrementAndGet() == 1 ? -10 : 404, -1);
            exchange.close();
        });
        var config = new JsonObject().put("enclave_platform", "aws-nitro")
                .put("core_attest_url", "http://127.0.0.1:" + server.getAddress().getPort() + "/attest");
        server.start();
        try {
            PrivateOperatorConfig.checkCore(config);
            assertEquals(2, requests.get());
            assertEquals("/", requestPath.get());
        } finally {
            server.stop(0);
        }
        var error = assertThrows(StartupException.class, () -> PrivateOperatorConfig.checkCore(config));
        assertTrue(error.getMessage().startsWith("E06: UID2ServicesUnreachableError"));
    }
}
