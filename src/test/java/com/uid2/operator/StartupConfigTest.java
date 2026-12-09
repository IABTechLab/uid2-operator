package com.uid2.operator;

import io.vertx.config.impl.spi.EnvVariablesConfigStoreFactory;
import io.vertx.core.Vertx;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.withSettings;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class StartupConfigTest {
    private final Vertx vertx = Vertx.vertx();
    private final String previousPath = System.getProperty(Const.Config.VERTX_CONFIG_PATH_PROP);

    @AfterEach
    void tearDown() {
        if (previousPath == null) System.clearProperty(Const.Config.VERTX_CONFIG_PATH_PROP);
        else System.setProperty(Const.Config.VERTX_CONFIG_PATH_PROP, previousPath);
        vertx.close().toCompletionStage().toCompletableFuture().join();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void publicOperatorReadsEnvironment(boolean emptyEnclavePlatform) throws Exception {
        var env = new HashMap<>(Map.of("KUBERNETES_SERVICE_HOST", "local", "core_api_token", "public-test-key",
                "core_attest_url", "http://core.invalid/attest"));
        if (emptyEnclavePlatform) env.put("enclave_platform", "");
        System.clearProperty(Const.Config.VERTX_CONFIG_PATH_PROP);
        // The shared retriever creates its own environment store through ServiceLoader.
        var envStore = new EnvVariablesConfigStoreFactory(() -> env);
        try (var ignored = mockConstruction(EnvVariablesConfigStoreFactory.class, withSettings().defaultAnswer(delegatesTo(envStore)))) {
            var config = Main.loadStartupConfig(vertx, env).toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
            assertEquals("public-test-key", config.getString("core_api_token"));
            assertEquals("http://core.invalid/attest", config.getString("core_attest_url"));
        }
    }

    @Test
    void unreadablePublicConfigFailsStartup(@TempDir Path temp) {
        System.setProperty(Const.Config.VERTX_CONFIG_PATH_PROP, temp.resolve("missing.json").toString());
        var startup = Main.loadStartupConfig(vertx, Map.of()).toCompletionStage().toCompletableFuture();
        var failure = assertThrows(ExecutionException.class, () -> startup.get(10, TimeUnit.SECONDS));
        assertTrue(failure.getCause().getMessage().contains("missing.json"), failure.getCause()::toString);
    }
}
