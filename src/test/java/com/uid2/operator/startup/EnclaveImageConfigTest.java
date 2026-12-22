package com.uid2.operator.startup;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import com.uid2.enclave.OperatorKeyRetrievalException;
import com.uid2.enclave.OperatorKeyRetrievalException.Reason;
import com.uid2.operator.MemoryAppender;
import com.uid2.operator.Const;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class EnclaveImageConfigTest {
    private static final InstanceIdPrefix PREFIX = new InstanceIdPrefix(
            Map.of("id", "12345", "attributes/tee-image-reference", "example/operator:1.2.3")::get, Clock.systemUTC());
    private static final Path CONF = Path.of("scripts/conf");
    private static final String LOCAL_KEY = "UID2-O-L-123-example";
    private static final String GCP_SECRET = "projects/example/secrets/operator-key/versions/1";
    private final Logger logger = (Logger) LoggerFactory.getLogger(EnclaveImageConfig.class);
    private final MemoryAppender logs = new MemoryAppender();

    @BeforeEach
    void captureLogs() {
        logs.start();
        logger.addAppender(logs);
    }

    @AfterEach
    void releaseLogs() {
        logger.detachAppender(logs);
        logs.stop();
    }

    private static Map<String, String> inputs(String scope, String environment, String key) {
        return new HashMap<>(Map.of("enclave_platform", "aws-nitro", "IDENTITY_SCOPE", scope,
                "DEPLOYMENT_ENVIRONMENT", environment, "operator_key", key, "uid_instance_id_prefix", "test-instance"));
    }

    private static JsonObject load(Map<String, String> env) throws Exception {
        return EnclaveImageConfig.load(CONF, env, config -> config.getString(Const.Config.CoreApiTokenProp));
    }

    @ParameterizedTest
    @CsvSource({
            // integ
            "integ, UID2-O-I-1-example, ok",
            "integ, EUID-O-P-2-example, E05",
            "integ, UID2-O-L-3-example, E05",
            "integ, EUID-O-L-3-example, E05",
            "integ, UID2-O-T-4-example, ok",
            "integ, legacy, ok",
            // prod
            "prod, UID2-O-I-1-example, E05",
            "prod, EUID-O-P-2-example, ok",
            "prod, UID2-O-L-3-example, E05",
            "prod, EUID-O-L-3-example, E05",
            "prod, UID2-O-T-4-example, ok",
            "prod, legacy, ok",
            // local
            "local, UID2-O-I-1-example, E05",
            "local, EUID-O-P-2-example, E05",
            "local, UID2-O-L-3-example, ok",
            "local, EUID-O-L-3-example, ok",
            "local, UID2-O-T-4-example, E05",
            "local, legacy, E05",
            "local, UID2-C-L-5-example, ok"})
    void validatesKeysByEnvironment(String environment, String key, String expected) throws Exception {
        var env = inputs("UID2", environment, key);
        setLocalOrigins(env);
        if (expected.equals("ok")) {
            assertEquals(key, load(env).getString("core_api_token"));
        } else {
            assertError(env, expected);
        }
    }

    @ParameterizedTest
    @CsvSource({
            "UID2, integ, https://core-integ.uidapi.com, https://optout-integ.uidapi.com",
            "UID2, prod,  https://core-prod.uidapi.com,  https://optout-prod.uidapi.com",
            "UID2, local, http://localhost:8100,         http://localhost:8200",
            "EUID, integ, https://core.integ.euid.eu,    https://optout.integ.euid.eu",
            "EUID, prod,  https://core.prod.euid.eu,     https://optout.prod.euid.eu",
            "EUID, local, http://localhost:8100,         http://localhost:8200"})
    void selectsImageConfigAndAppliesOnlyLocalOrigins(String scope, String environment, String coreOrigin,
                                                      String optoutOrigin) throws Exception {
        String identityScope = scope.toLowerCase(Locale.ROOT);
        var baked = new JsonObject(Files.readString(CONF.resolve(identityScope + "-" + environment + "-config.json")));
        var env = inputs(scope, environment, environment.equals("local") ? LOCAL_KEY : "legacy");
        setLocalOrigins(env);
        var config = load(env);
        assertEquals("test-instance", config.getString("uid_instance_id_prefix"));
        assertEquals(identityScope, config.getString("identity_scope"));
        assertEquals("aws-nitro", config.getString("enclave_platform"));
        assertTrue(config.getBoolean("optout_inmem_cache"));
        assertUrls(config, baked, EnclaveImageConfig.CORE_URLS, coreOrigin);
        assertUrls(config, baked, EnclaveImageConfig.OPTOUT_URLS, optoutOrigin);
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

    @ParameterizedTest
    @CsvSource({"aws, aws-nitro, ${IDENTITY_SCOPE}", "gcp-oidc, gcp-oidc, UID2", "azure-cc, azure-cc, UID2"})
    void dockerfilesSetImageEnvironment(String directory, String platform, String scope) throws Exception {
        var lines = Files.readAllLines(Path.of("scripts", directory, "Dockerfile"));
        assertTrue(lines.contains("ENV enclave_platform=" + platform));
        assertTrue(lines.contains("ENV IDENTITY_SCOPE=" + scope));
        if (directory.equals("aws")) {
            assertTrue(lines.contains("ARG IDENTITY_SCOPE=UID2"));
            assertTrue(Files.readString(Path.of("Makefile.eif")).contains("--build-arg IDENTITY_SCOPE='EUID'"));
        }
    }

    @ParameterizedTest
    @CsvSource({"gcp-oidc, integ", "gcp-oidc, prod", "azure-cc, integ", "azure-cc, prod"})
    void ignoresLegacyCloudOrigins(String platform, String environment) throws Exception {
        var env = platformInputs(platform);
        env.put("DEPLOYMENT_ENVIRONMENT", environment);
        setLocalOrigins(env);
        var config = EnclaveImageConfig.load(CONF, env, ignored -> "legacy", PREFIX);
        var baked = new JsonObject(Files.readString(CONF.resolve("uid2-" + environment + "-config.json")));
        assertUrls(config, baked, EnclaveImageConfig.CORE_URLS, "https://core-" + environment + ".uidapi.com");
        assertUrls(config, baked, EnclaveImageConfig.OPTOUT_URLS, "https://optout-" + environment + ".uidapi.com");
        assertEquals(1, logs.search("CORE_BASE_URL and OPTOUT_BASE_URL", Level.WARN).size());
    }

    @Test
    void imageFilesDefineAllEndpointsAndLocalKeepsTheirPaths() throws Exception {
        var defaults = new JsonObject(Files.readString(CONF.resolve("default-config.json")));
        var fields = Stream.concat(EnclaveImageConfig.CORE_URLS.stream(), EnclaveImageConfig.OPTOUT_URLS.stream()).toList();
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

    @ParameterizedTest
    @ValueSource(strings = {"", "https://", "https://example.invalid/", "https://example.invalid/path",
            "https://user@example.invalid", "http://example.invalid?query", "http://example.invalid#fragment",
            "file://example.invalid"})
    void rejectsInvalidLocalOriginForEitherService(String origin) {
        for (String field : List.of("CORE_BASE_URL", "OPTOUT_BASE_URL")) {
            var env = inputs("UID2", "local", LOCAL_KEY);
            env.put("CORE_BASE_URL", "https://core.invalid");
            env.put("OPTOUT_BASE_URL", "https://optout.invalid");
            env.put(field, origin);
            assertError(env, "E04");
        }
    }

    @ParameterizedTest
    @CsvSource({
            "DEPLOYMENT_ENVIRONMENT,     , E03",
            "DEPLOYMENT_ENVIRONMENT, test, E04",
            "operator_key,           ''  , E03",
            "operator_key,               , E03",
            "uid_instance_id_prefix,     , E03",
            "uid_instance_id_prefix, ''  , E03",
            "uid_instance_id_prefix, ' ' , E03"})
    void rejectsMissingOrUnsupportedInputs(String name, String value, String expectedCode) {
        var env = inputs("UID2", "prod", "legacy");
        if (value == null) env.remove(name);
        else env.put(name, value);
        assertError(env, expectedCode);
    }

    @ParameterizedTest
    @ValueSource(strings = {"enclave_platform", "IDENTITY_SCOPE"})
    void rejectsMissingAzureImageSetting(String setting) {
        var env = inputs("UID2", "prod", "unused");
        env.put("enclave_platform", "azure-cc");
        env.remove(setting);
        var error = assertThrows(IllegalStateException.class, () -> load(env));
        assertTrue(error.getMessage().contains(setting));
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
    @CsvSource({
            "gcp-oidc, NOT_FOUND,         E02: OperatorKeyNotFoundError,   operator-private-gcp-confidential-space",
            "gcp-oidc, PERMISSION_DENIED, E08: OperatorKeyPermissionError, operator-private-gcp-confidential-space",
            "azure-cc, NOT_FOUND,         E02: OperatorKeyNotFoundError,   operator-guide-azure-enclave",
            "azure-cc, PERMISSION_DENIED, E08: OperatorKeyPermissionError, operator-guide-azure-enclave"})
    void reportsKeyRetrievalFailure(String platform, Reason reason, String expected, String guide) {
        var failure = new OperatorKeyRetrievalException(reason, "secret detail", new RuntimeException());
        var error = assertThrows(StartupException.class, () -> failRetrieval(platform, failure));
        assertEquals(List.of(expected, "secret detail"), error.getMessage().lines().limit(2).toList());
        assertTrue(error.getMessage().contains(guide), error::getMessage);
        assertSame(failure, error.getCause());
    }

    @Test
    void propagatesOtherRetrievalFailures() {
        var failure = new IllegalArgumentException();
        assertSame(failure, assertThrows(Exception.class, () -> failRetrieval("gcp-oidc", failure)));
    }

    private static void failRetrieval(String platform, Exception failure) throws Exception {
        EnclaveImageConfig.load(CONF, platformInputs(platform), config -> { throw failure; }, PREFIX);
    }

    @Test
    void rejectsBlankGcpSecretNameBeforeMetadataOrKeyRetrieval() {
        var env = platformInputs("gcp-oidc");
        env.put("API_TOKEN_SECRET_NAME", " ");
        var prefix = new InstanceIdPrefix(field -> fail("unexpected metadata request"), Clock.systemUTC());
        var error = assertThrows(StartupException.class, () -> EnclaveImageConfig.load(CONF, env,
                config -> fail("unexpected key retrieval"), prefix));
        assertEquals(List.of("E03: ConfigurationMissingError", "API_TOKEN_SECRET_NAME"),
                error.getMessage().lines().limit(2).toList());
    }

    @ParameterizedTest
    @ValueSource(strings = {"projects/example/secrets/operator-key/versions/1",
            "projects/example/secrets/operator-key/versions/latest",
            "projects/example/locations/europe-west1/secrets/operator-key/versions/1"})
    void retrievesKeyUsingGcpSecretName(String name) throws Exception {
        var env = platformInputs("gcp-oidc");
        env.put("API_TOKEN_SECRET_NAME", name);
        var config = EnclaveImageConfig.load(CONF, env, resolved -> {
            assertEquals(name, resolved.getString(Const.Config.GcpSecretVersionNameProp));
            return "UID2-O-P-1-example";
        }, PREFIX);
        assertEquals("UID2-O-P-1-example", config.getString(Const.Config.CoreApiTokenProp));
    }

    @ParameterizedTest
    @CsvSource({
            "gcp-oidc,  gcp-599447-1.2.3",
            "aws-nitro, test-instance"})
    void putsResolvedInstancePrefixIntoConfig(String platform, String expected) throws Exception {
        var config = EnclaveImageConfig.load(CONF, platformInputs(platform), resolved -> "legacy", PREFIX);
        assertEquals(expected, config.getString(Const.Config.UidInstanceIdPrefixProp));
    }

    @ParameterizedTest
    @CsvSource({
            "gcp-oidc, ''",
            "gcp-oidc, ' '",
            "azure-cc, ''",
            "azure-cc, ' '"})
    void rejectsBlankRetrievedKey(String platform, String key) {
        var error = assertThrows(StartupException.class,
                () -> EnclaveImageConfig.load(CONF, platformInputs(platform), config -> key, PREFIX));
        assertEquals(List.of("E03: ConfigurationMissingError", "operator_key"), error.getMessage().lines().limit(2).toList());
    }

    @Test
    void retrievesKeyUsingAzureVaultAndSecretName() throws Exception {
        var config = EnclaveImageConfig.load(CONF, platformInputs("azure-cc"), resolved -> {
            assertEquals("azure-vault", resolved.getString(Const.Config.AzureVaultNameProp));
            assertEquals("azure-token", resolved.getString(Const.Config.AzureSecretNameProp));
            return "UID2-O-P-1-example";
        }, PREFIX);
        assertEquals("UID2-O-P-1-example", config.getString(Const.Config.CoreApiTokenProp));
    }

    @Test
    void ignoresUrlOverridesOutsideLocalAndWarnsOnce() throws Exception {
        var env = inputs("UID2", "prod", "legacy");
        for (String name : List.of("core_attest_url", "core_api_token", "CORE_BASE_URL", "OPTOUT_BASE_URL")) {
            env.put(name, "ignored-value");
        }
        var config = load(env);
        assertEquals("https://core-prod.uidapi.com/attest", config.getString("core_attest_url"));
        assertEquals("legacy", config.getString("core_api_token"));
        var warnings = logs.search("", Level.WARN);
        assertEquals(1, warnings.size());
        String warning = warnings.getFirst().getFormattedMessage();
        assertTrue(warning.contains("CORE_BASE_URL") && warning.contains("OPTOUT_BASE_URL"));
        assertTrue(warning.contains("ignored"));
        assertTrue(logs.getLoggedEvents().stream().noneMatch(event -> event.getFormattedMessage().contains("ignored-value")));
    }

    @ParameterizedTest
    @CsvSource({
            "gcp-oidc, TrUe,  false",
            "azure-cc, false, TRUE",
            "azure-cc, true,  true"})
    void warnsOnceForIgnoredFlags(String platform, String debug, String skip) throws Exception {
        var env = platformInputs(platform);
        env.put("DEBUG_MODE", debug);
        env.put("SKIP_VALIDATIONS", skip);
        EnclaveImageConfig.load(CONF, env, config -> "legacy", PREFIX);
        assertEquals(1, logs.search("DEBUG_MODE and SKIP_VALIDATIONS are ignored", Level.WARN).size());
    }

    @ParameterizedTest
    @CsvSource({
            "gcp-oidc,  false, false",
            "azure-cc,  false, false",
            "aws-nitro, true,  true"})
    void doesNotWarnForFalseFlagsOrOnAws(String platform, String debug, String skip) throws Exception {
        var env = platformInputs(platform);
        env.put("DEBUG_MODE", debug);
        env.put("SKIP_VALIDATIONS", skip);
        EnclaveImageConfig.load(CONF, env, config -> "legacy", PREFIX);
        assertEquals(List.of(), logs.search("", Level.WARN));
    }

    @ParameterizedTest
    @ValueSource(strings = {"gcp-oidc", "azure-cc"})
    void doesNotWarnWhenIgnoredFlagsAreUnset(String platform) throws Exception {
        EnclaveImageConfig.load(CONF, platformInputs(platform), config -> "legacy", PREFIX);
        assertEquals(List.of(), logs.search("", Level.WARN));
    }

    private static Map<String, String> platformInputs(String platform) {
        var env = inputs("UID2", "prod", "legacy");
        env.put("enclave_platform", platform);
        env.put("API_TOKEN_SECRET_NAME", GCP_SECRET);
        env.put("VAULT_NAME", "azure-vault");
        env.put("OPERATOR_KEY_SECRET_NAME", "azure-token");
        return env;
    }

    private static void assertError(Map<String, String> env, String code) {
        var error = assertThrows(StartupException.class, () -> load(env));
        assertTrue(error.getMessage().startsWith(code), error::getMessage);
        assertTrue(error.getMessage().contains("operator-guide-aws-marketplace"));
    }
}
