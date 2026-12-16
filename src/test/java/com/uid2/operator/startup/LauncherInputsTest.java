package com.uid2.operator.startup;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.uid2.operator.MemoryAppender;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class LauncherInputsTest {
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-01-01T12:34:56Z"), ZoneOffset.UTC);
    private static final Path CONF = Path.of("scripts/conf");

    private static Map<String, String> inputs(String platform) {
        return new HashMap<>(Map.of("enclave_platform", platform, "IDENTITY_SCOPE", "UID2",
                "DEPLOYMENT_ENVIRONMENT", "prod", "operator_key", "legacy", "API_TOKEN_SECRET_NAME", "secret",
                "VAULT_NAME", "vault", "OPERATOR_KEY_SECRET_NAME", "secret", "uid_instance_id_prefix", "host"));
    }

    @ParameterizedTest
    @CsvSource({
            "12345, us-docker.pkg.dev/project/repo/operator:1.2.3-gcp-oidc, gcp-599447-1.2.3",
            "12345, operator@sha256:abcd, gcp-599447-unknown",
            "     , image:1.2.3,     gcp-unknown-1.2.3",
            "12345,                , gcp-599447-unknown",
            "     ,                , gcp-unknown-unknown",
            "''   , ''             , gcp-unknown-unknown"})
    void gcpKeepsAvailableMetadata(String id, String image, String expected) throws Exception {
        var metadata = Map.of("id", Optional.ofNullable(id),
                "attributes/tee-image-reference", Optional.ofNullable(image));
        var prefix = new InstanceIdPrefix(field -> metadata.get(field).orElseThrow(IOException::new), CLOCK);
        var env = inputs("gcp-oidc");
        var config = EnclaveImageConfig.load(CONF, env, c -> "legacy", prefix);
        assertEquals(expected, config.getString("uid_instance_id_prefix"));
        assertEquals("host", env.get("uid_instance_id_prefix"));
    }

    @ParameterizedTest
    @CsvSource({
            "azure-cc, 1.2.3, azr-c10041-1.2.3",
            "azure-cc,      , azr-c10041-unknown",
            "aws-nitro,1.2.3, host"})
    void onlyAzureUsesTimeAndImageVersion(String platform, String version, String expected) throws Exception {
        var env = inputs(platform);
        Optional.ofNullable(version).ifPresent(v -> env.put("IMAGE_VERSION", v));
        var prefix = new InstanceIdPrefix(field -> fail("unexpected metadata request"), CLOCK);
        var config = EnclaveImageConfig.load(CONF, env, c -> "legacy", prefix);
        assertEquals(expected, config.getString("uid_instance_id_prefix"));
    }

    @Test
    void checksSecretNameBeforeReadingFilesOrMetadata() {
        var env = inputs("gcp-oidc");
        env.remove("API_TOKEN_SECRET_NAME");
        var prefix = new InstanceIdPrefix(field -> fail("unexpected metadata request"), CLOCK);
        assertThrows(StartupException.class, () -> EnclaveImageConfig.load(Path.of("missing"), env,
                c -> fail("unexpected key retrieval"), prefix));
    }

    @ParameterizedTest
    @CsvSource({
            "gcp-oidc,  TrUe, false, 1",
            "azure-cc, false, TRUE,  1",
            "azure-cc, true,  true,  1",
            "gcp-oidc, false, false, 0",
            "azure-cc,      ,      , 0",
            "aws-nitro,true,  true,  0"})
    void warnsOnceForIgnoredFlags(String platform, String debug, String skip, int expected) throws Exception {
        var env = inputs(platform);
        Optional.ofNullable(debug).ifPresent(v -> env.put("DEBUG_MODE", v));
        Optional.ofNullable(skip).ifPresent(v -> env.put("SKIP_VALIDATIONS", v));
        var logger = (Logger) LoggerFactory.getLogger(EnclaveImageConfig.class);
        var logs = new MemoryAppender();
        logs.start();
        logger.addAppender(logs);
        try {
            EnclaveImageConfig.load(CONF, env, c -> "legacy", new InstanceIdPrefix(field -> "12345", CLOCK));
            assertEquals(expected, logs.search("DEBUG_MODE and SKIP_VALIDATIONS are ignored", Level.WARN).size());
        } finally {
            logger.detachAppender(logs);
            logs.stop();
        }
    }
}
