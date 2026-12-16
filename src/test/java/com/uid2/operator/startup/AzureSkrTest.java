package com.uid2.operator.startup;

import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.util.ArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AzureSkrTest {
    private final JsonObject azure = new JsonObject().put("enclave_platform", "azure-cc");
    private final ArrayList<Long> delays = new ArrayList<>();
    private final AzureSkr.Connect connect = mock(AzureSkr.Connect.class);

    @Test
    void stopsWhenSidecarAcceptsConnections() throws Exception {
        doThrow(new IOException(), new IOException()).doNothing().when(connect).attempt();
        AzureSkr.awaitReady(azure, connect, delays::add);
        verify(connect, times(3)).attempt();
        assertThat(delays).containsExactly(1000L, 2000L);
    }

    @Test
    void failsAfterFifteenAttemptsWithoutFinalSleep() throws Exception {
        doThrow(new IOException()).when(connect).attempt();
        var error = assertThrows(IllegalStateException.class, () -> AzureSkr.awaitReady(azure, connect, delays::add));
        assertEquals("SKR sidecar not ready after 15 attempts", error.getMessage());
        verify(connect, times(15)).attempt();
        assertThat(delays).containsExactly(1000L, 2000L, 3000L, 4000L, 5000L, 6000L, 7000L,
                8000L, 9000L, 10000L, 11000L, 12000L, 13000L, 14000L);
    }

    @ParameterizedTest
    @ValueSource(strings = {"gcp-oidc", "aws-nitro"})
    void skipsOtherPlatforms(String platform) throws Exception {
        var config = new JsonObject().put("enclave_platform", platform);
        AzureSkr.awaitReady(config, () -> fail("unexpected connect"), delay -> fail("unexpected sleep"));
    }
}
