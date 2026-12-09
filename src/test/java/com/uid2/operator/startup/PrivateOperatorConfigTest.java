package com.uid2.operator.startup;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.uid2.operator.MemoryAppender;
import com.uid2.operator.Const;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class PrivateOperatorConfigTest {
    private static final Path CONF = Path.of("scripts/conf");
    private static final String LOCAL_KEY = "UID2-O-L-123-example";

    private static Map<String, String> inputs(String scope, String environment, String key) {
        return new HashMap<>(Map.of("enclave_platform", "aws-nitro", "IDENTITY_SCOPE", scope,
                "environment", environment, "operator_key", key, "uid_instance_id_prefix", "test-instance"));
    }

    private static StartupConfig loadStartup(Map<String, String> env) throws Exception {
        return PrivateOperatorConfig.load(CONF, env, config -> fail("AWS reads the key from its inputs"));
    }

    private static JsonObject load(Map<String, String> env) throws Exception {
        return loadStartup(env).config();
    }

    @ParameterizedTest
    @CsvSource({"UID2-O-I-1-example, integ", "EUID-O-P-2-example, prod", "UID2-O-L-123-example, local",
            "EUID-O-L-3-example, local", "UID2-O-T-4-example, integ prod", "legacy, integ prod", "UID2-C-L-5-example, none"})
    void validatesKeysByEnvironment(String key, String acceptedEnvironments) throws Exception {
        var accepted = List.of(acceptedEnvironments.split(" "));
        for (String scope : List.of("UID2", "EUID")) {
            for (String environment : List.of("integ", "prod", "local")) {
                var env = inputs(scope, environment, key);
                for (boolean override : List.of(false, true)) {
                    if (override) setLocalOrigins(env);
                    if (!accepted.contains(environment)) {
                        assertError(env, "E05");
                    } else if (environment.equals("local") && !override) {
                        assertError(env, "E04");
                    } else {
                        var startup = loadStartup(env);
                        assertEquals(key, startup.operatorKey());
                        assertNull(startup.config().getString("core_api_token"));
                    }
                }
            }
        }
    }

    @ParameterizedTest
    @CsvSource({"UID2,integ", "UID2,prod", "UID2,local", "EUID,integ", "EUID,prod", "EUID,local"})
    void selectsImageConfigAndAppliesOnlyLocalOrigins(String scope, String environment) throws Exception {
        boolean local = environment.equals("local");
        String identityScope = scope.toLowerCase(Locale.ROOT);
        var baked = new JsonObject(Files.readString(CONF.resolve(identityScope + "-" + environment + "-config.json")));
        var env = inputs(scope, environment, local ? LOCAL_KEY : "legacy");
        setLocalOrigins(env);
        var config = load(env);
        assertEquals("test-instance", config.getString("uid_instance_id_prefix"));
        assertEquals(identityScope, config.getString("identity_scope"));
        assertEquals("aws-nitro", config.getString("enclave_platform"));
        assertTrue(config.getBoolean("optout_inmem_cache"));
        String suffix = scope.equals("EUID") ? "." + environment + ".euid.eu" : "-" + environment + ".uidapi.com";
        assertUrls(config, baked, PrivateOperatorConfig.CORE_URLS, local ? "http://localhost:8100" : "https://core" + suffix);
        assertUrls(config, baked, PrivateOperatorConfig.OPTOUT_URLS, local ? "http://localhost:8200" : "https://optout" + suffix);
    }

    @Test
    void mixedCaseAndPaddedInputsSelectTheBakedConfig() throws Exception {
        var env = inputs(" EuId\n", "PrOd\n", "legacy");
        assertEquals("https://core.prod.euid.eu/attest", load(env).getString("core_attest_url"));
        env.put("DEPLOYMENT_ENVIRONMENT", " InTeG ");
        assertEquals("https://core.integ.euid.eu/attest", load(env).getString("core_attest_url"));
    }

    @Test
    void validatesAndReturnsTheStrippedKey() throws Exception {
        var env = inputs("UID2", "local", LOCAL_KEY + "\n");
        setLocalOrigins(env);
        assertEquals(LOCAL_KEY, loadStartup(env).operatorKey());
        env.put("environment", "integ");
        assertError(env, "E05");
        env.put("environment", "prod");
        assertError(env, "E05");
    }

    private static void setLocalOrigins(Map<String, String> env) {
        env.put("CORE_BASE_URL", "http://localhost:8100");
        env.put("OPTOUT_BASE_URL", "http://localhost:8200");
    }

    private static void assertUrls(JsonObject config, JsonObject baked, List<String> fields, String origin) {
        for (String field : fields) {
            URI uri = URI.create(config.getString(field));
            assertEquals(origin, uri.getScheme() + "://" + uri.getAuthority(), field);
            assertEquals(URI.create(baked.getString(field)).getRawPath(), uri.getRawPath(), field);
        }
    }

    @Test
    void imageFilesDefineAllEndpointsAndLocalKeepsTheirPaths() throws Exception {
        var defaults = new JsonObject(Files.readString(CONF.resolve("default-config.json")));
        var fields = Stream.concat(PrivateOperatorConfig.CORE_URLS.stream(), PrivateOperatorConfig.OPTOUT_URLS.stream()).toList();
        for (String scope : List.of("uid2", "euid")) {
            for (String environment : List.of("integ", "prod", "local")) {
                var file = new JsonObject(Files.readString(CONF.resolve(scope + "-" + environment + "-config.json")));
                var reference = new JsonObject(Files.readString(CONF.resolve(scope + "-integ-config.json")));
                for (String field : fields) {
                    assertFalse(defaults.containsKey(field), field);
                    var uri = URI.create(file.getString(field));
                    assertEquals(URI.create(reference.getString(field)).getPath(), uri.getPath(), field);
                    if (environment.equals("local")) assertTrue(uri.getHost().endsWith(".invalid"));
                }
                file.forEach(entry -> {
                    if (entry.getValue() instanceof String value && value.startsWith("https://")) {
                        assertTrue(fields.contains(entry.getKey()), entry.getKey());
                    }
                });
            }
        }
    }

    @Test
    void rootDefaultConfigStaysPublic() throws Exception {
        var root = new JsonObject(Files.readString(Path.of("conf/default-config.json")));
        assertEquals("public", root.getString("operator_type"));
        assertNull(root.getString("enclave_platform"));
        assertNull(root.getString("core_attest_url"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "https://", "https://example.invalid/", "https://example.invalid/path",
            "https://user@example.invalid", "http://example.invalid?query", "http://example.invalid#fragment",
            "file://example.invalid", "http://example.invalid:65536"})
    void rejectsInvalidLocalOriginForEitherService(String origin) {
        for (String field : List.of("CORE_BASE_URL", "OPTOUT_BASE_URL")) {
            var env = inputs("UID2", "local", LOCAL_KEY);
            env.put("CORE_BASE_URL", "https://core.invalid");
            env.put("OPTOUT_BASE_URL", "https://optout.invalid");
            env.put(field, origin);
            assertError(env, "E04");
        }
    }

    @Test
    void rejectsMissingOrUnsupportedInputs() {
        var env = inputs("UID2", "prod", "legacy");
        env.remove("environment");
        assertError(env, "E03");
        env.put("DEPLOYMENT_ENVIRONMENT", "test");
        assertError(env, "E04");
        env.put("DEPLOYMENT_ENVIRONMENT", "prod");
        env.put("operator_key", "");
        assertError(env, "E03");
        env.remove("operator_key");
        assertError(env, "E03");
    }

    @ParameterizedTest
    @CsvSource({"gcp-oidc,API_TOKEN_SECRET_NAME,operator-private-gcp-confidential-space",
            "azure-cc,VAULT_NAME,operator-guide-azure-enclave",
            "azure-cc,OPERATOR_KEY_SECRET_NAME,operator-guide-azure-enclave"})
    void missingSecretLocationUsesPlatformError(String platform, String field, String guide) {
        var env = inputs("UID2", "prod", "unused");
        env.put("enclave_platform", platform);
        env.put("VAULT_NAME", "example");
        for (String missing : java.util.Arrays.asList(null, " ")) {
            env.put(field, missing);
            var error = assertThrows(StartupException.class, () -> load(env));
            assertTrue(error.getMessage().startsWith("E03: ConfigurationMissingError\n" + field));
            assertTrue(error.getMessage().contains(guide));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"gcp-oidc", "azure-cc"})
    void retrievesKeyUsingPlatformSecretLocation(String platform) throws Exception {
        var env = inputs("UID2", "prod", "ignored");
        env.put("enclave_platform", platform);
        env.put("API_TOKEN_SECRET_NAME", "gcp-token");
        env.put("VAULT_NAME", "azure-vault");
        env.put("OPERATOR_KEY_SECRET_NAME", "azure-token");
        var startup = PrivateOperatorConfig.load(CONF, env, resolved -> {
            if (platform.equals("gcp-oidc")) {
                assertEquals("gcp-token", resolved.getString(Const.Config.GcpSecretVersionNameProp));
            } else {
                assertEquals("azure-vault", resolved.getString(Const.Config.AzureVaultNameProp));
                assertEquals("azure-token", resolved.getString(Const.Config.AzureSecretNameProp));
            }
            return "UID2-O-P-1-example\n";
        });
        assertEquals("UID2-O-P-1-example", startup.operatorKey());
        assertNull(startup.config().getString(Const.Config.CoreApiTokenProp));
    }

    @Test
    void privateConfigIgnoresOtherConfigSourcesAndWarnsOnce() throws Exception {
        var env = inputs("UID2", "prod", "legacy");
        for (String name : List.of("core_attest_url", "core_api_token", "CORE_BASE_URL", "OPTOUT_BASE_URL",
                "VERTX_CONFIG_PATH", "VERTX_DEFAULT_CONFIG_PATH")) {
            env.put(name, "ignored-value");
        }
        String previous = System.setProperty("core_attest_url", "ignored-property");
        var logger = (Logger) LoggerFactory.getLogger(PrivateOperatorConfig.class);
        var logs = new MemoryAppender();
        logs.start();
        logger.addAppender(logs);
        try {
            var startup = loadStartup(env);
            var config = startup.config();
            assertEquals("https://core-prod.uidapi.com/attest", config.getString("core_attest_url"));
            assertEquals("legacy", startup.operatorKey());
            assertNull(config.getString("core_api_token"));
            var warnings = logs.search("", Level.WARN);
            assertEquals(1, warnings.size());
            String warning = warnings.getFirst().getFormattedMessage();
            assertTrue(warning.contains("CORE_BASE_URL") && warning.contains("OPTOUT_BASE_URL"));
            assertTrue(warning.contains("ignored"));
            assertTrue(logs.getLoggedEvents().stream().noneMatch(event -> event.getFormattedMessage().contains("ignored-value")));
        } finally {
            logger.detachAppender(logs);
            logs.stop();
            if (previous == null) System.clearProperty("core_attest_url");
            else System.setProperty("core_attest_url", previous);
        }
    }

    private static void assertError(Map<String, String> env, String code) {
        var error = assertThrows(StartupException.class, () -> load(env));
        assertTrue(error.getMessage().startsWith(code), error::getMessage);
        assertTrue(error.getMessage().contains("operator-guide-aws-marketplace"));
    }
}
