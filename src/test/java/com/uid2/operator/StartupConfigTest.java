package com.uid2.operator;

import com.sun.net.httpserver.HttpServer;
import io.vertx.core.Vertx;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class StartupConfigTest {
    @Test
    void publicOperatorReadsProcessEnvironment(@TempDir Path temp) throws Exception {
        var overrides = temp.resolve("override.json");
        Files.writeString(overrides, "{}");
        var output = temp.resolve("startup.log");
        var launcher = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin/java").toString(),
                "-cp", System.getProperty("java.class.path"), StartupConfigTest.class.getName())
                .redirectErrorStream(true).redirectOutput(output.toFile());
        var env = launcher.environment();
        env.remove("enclave_platform");
        env.remove("DEPLOYMENT_ENVIRONMENT");
        env.remove("environment");
        env.put("KUBERNETES_SERVICE_HOST", "local");
        env.put("VERTX_CONFIG_PATH", overrides.toString());
        env.put("core_api_token", "public-test-key");
        env.put("core_attest_url", "http://core.invalid/attest");
        Process process = launcher.start();
        try {
            assertTrue(process.waitFor(20, TimeUnit.SECONDS));
            assertEquals(0, process.exitValue(), () -> "See " + output);
        } finally {
            process.destroyForcibly();
        }
    }

    public static void main(String[] args) throws Exception {
        Vertx vertx = Vertx.vertx();
        try {
            record Startup(JsonObject config, String key) {}
            var ready = new CompletableFuture<Startup>();
            Main.loadStartupConfig(vertx, (config, key) -> ready.complete(new Startup(config, key)));
            var startup = ready.get(10, TimeUnit.SECONDS);
            assertEquals("public-test-key", startup.key());
            assertEquals("http://core.invalid/attest", startup.config().getString("core_attest_url"));
        } finally {
            vertx.close().toCompletionStage().toCompletableFuture().join();
        }
    }

    @Test
    void coreProbeAcceptsAnyHttpStatusAndReportsConnectionFailure() throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var requestPath = new AtomicReference<String>();
        server.createContext("/", exchange -> {
            requestPath.set(exchange.getRequestURI().toString());
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });
        var config = new JsonObject().put("enclave_platform", "aws-nitro")
                .put("core_attest_url", "http://127.0.0.1:" + server.getAddress().getPort() + "/attest");
        server.start();
        try {
            PrivateOperatorConfig.checkCore(config);
            assertEquals("/", requestPath.get());
        } finally {
            server.stop(0);
        }
        var error = assertThrows(StartupException.class, () -> PrivateOperatorConfig.checkCore(config));
        assertTrue(error.getMessage().startsWith("E06: UID2ServicesUnreachableError"));
    }
}
