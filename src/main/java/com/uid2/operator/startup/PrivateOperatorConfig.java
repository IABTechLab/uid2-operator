package com.uid2.operator.startup;

import com.uid2.operator.Const;
import com.uid2.operator.model.IdentityScope;
import com.uid2.shared.cloud.CloudUtils;
import io.vertx.core.json.JsonObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

public final class PrivateOperatorConfig {
    private static final Logger LOGGER = LoggerFactory.getLogger(PrivateOperatorConfig.class);
    static final List<String> CORE_URLS = List.of("core_attest_url", "sites_metadata_path", "clients_metadata_path",
            "client_side_keypairs_metadata_path", "keysets_metadata_path", "keyset_keys_metadata_path",
            "salts_metadata_path", "services_metadata_path", "service_links_metadata_path",
            "cloud_encryption_keys_metadata_path", "runtime_config_metadata_path");
    static final List<String> OPTOUT_URLS = List.of("optout_metadata_path", "optout_api_uri");
    private static final Pattern KEY = Pattern.compile("(?:UID2|EUID)-(.)-([IPL])-\\d+-.*");

    private static final int CORE_ATTEMPTS = 3;
    private static final int CORE_TIMEOUT_MS = 5000;

    @FunctionalInterface
    public interface KeyRetriever {
        String retrieve(JsonObject config) throws Exception;
    }

    private enum DeploymentEnvironment {
        INTEG("I"), PROD("P"), LOCAL("L");

        final String keyLetter;

        DeploymentEnvironment(String keyLetter) {
            this.keyLetter = keyLetter;
        }
    }

    private record Deployment(IdentityScope scope, DeploymentEnvironment environment) {}

    public static StartupConfig load(Path directory, Map<String, String> inputs, KeyRetriever keyRetriever) throws Exception {
        var platform = EnclavePlatform.fromConfig(inputs.get(Const.Config.EnclavePlatformProp));
        var deployment = resolveDeployment(inputs, platform);
        var config = readBakedConfig(directory, deployment);
        applyPlatformInputs(config, inputs, platform);
        String key = platform == EnclavePlatform.AWS_NITRO ? inputs.get("operator_key") : keyRetriever.retrieve(config);
        key = validateKey(key, deployment.environment(), platform);
        applyLocalOverrides(config, inputs, deployment.environment(), platform);
        return new StartupConfig(config, key);
    }

    private static Deployment resolveDeployment(Map<String, String> inputs, EnclavePlatform platform) {
        String environment = inputs.getOrDefault("DEPLOYMENT_ENVIRONMENT", inputs.get("environment"));
        if (environment == null || environment.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", "environment");
        }
        DeploymentEnvironment deployment;
        try {
            deployment = DeploymentEnvironment.valueOf(environment.strip().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new StartupException(platform, "E04: ConfigurationValueError", "environment");
        }
        try {
            var scope = IdentityScope.valueOf(inputs.getOrDefault("IDENTITY_SCOPE", "").strip().toUpperCase(Locale.ROOT));
            return new Deployment(scope, deployment);
        } catch (IllegalArgumentException e) {
            throw new StartupException(platform, "E04: ConfigurationValueError", "IDENTITY_SCOPE");
        }
    }

    private static JsonObject readBakedConfig(Path directory, Deployment deployment) throws IOException {
        String filename = (deployment.scope().name() + "-" + deployment.environment().name()).toLowerCase(Locale.ROOT);
        return read(directory.resolve("default-config.json")).mergeIn(read(directory.resolve(filename + "-config.json")));
    }

    private static void applyPlatformInputs(JsonObject config, Map<String, String> inputs, EnclavePlatform platform) {
        config.put(Const.Config.EnclavePlatformProp, platform.configValue);
        if (inputs.containsKey("uid_instance_id_prefix")) {
            config.put("uid_instance_id_prefix", inputs.get("uid_instance_id_prefix"));
        }
        switch (platform) {
            case AWS_NITRO -> {}
            case GCP_OIDC -> config.put(Const.Config.GcpSecretVersionNameProp, required(inputs, "API_TOKEN_SECRET_NAME", platform));
            case AZURE_CC -> config.put(Const.Config.AzureVaultNameProp, required(inputs, "VAULT_NAME", platform))
                    .put(Const.Config.AzureSecretNameProp, required(inputs, "OPERATOR_KEY_SECRET_NAME", platform));
        }
    }

    private static String validateKey(String key, DeploymentEnvironment environment, EnclavePlatform platform) {
        if (key == null || key.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", "operator_key");
        }
        key = key.strip();
        var match = KEY.matcher(key);
        boolean local = environment == DeploymentEnvironment.LOCAL;
        boolean valid = match.matches()
                ? environment.keyLetter.equals(match.group(2)) && (!local || "O".equals(match.group(1)))
                : !local;
        if (!valid) {
            throw new StartupException(platform, "E05: OperatorKeyValidationError", "operator_key");
        }
        return key;
    }

    private static void applyLocalOverrides(JsonObject config, Map<String, String> inputs,
                                            DeploymentEnvironment environment, EnclavePlatform platform) {
        if (environment == DeploymentEnvironment.LOCAL) {
            replaceOrigin(config, CORE_URLS, inputs, "CORE_BASE_URL", platform);
            replaceOrigin(config, OPTOUT_URLS, inputs, "OPTOUT_BASE_URL", platform);
        } else if (inputs.containsKey("CORE_BASE_URL") || inputs.containsKey("OPTOUT_BASE_URL")) {
            LOGGER.warn("CORE_BASE_URL and OPTOUT_BASE_URL overrides are ignored outside local");
        }
    }

    private static String required(Map<String, String> inputs, String name, EnclavePlatform platform) {
        String value = inputs.get(name);
        if (value == null || value.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", name);
        }
        return value;
    }

    private static JsonObject read(Path path) throws IOException {
        return new JsonObject(Files.readString(path));
    }

    private static void replaceOrigin(JsonObject config, List<String> fields, Map<String, String> inputs,
                                      String name, EnclavePlatform platform) {
        URI origin;
        try {
            origin = new URI(inputs.getOrDefault(name, "")).parseServerAuthority();
            if (!("http".equalsIgnoreCase(origin.getScheme()) || "https".equalsIgnoreCase(origin.getScheme()))
                    || origin.getHost() == null || origin.getRawAuthority().endsWith(":")
                    || origin.getPort() == 0 || origin.getPort() > 65535 || origin.getUserInfo() != null
                    || !origin.getRawPath().isEmpty() || origin.getRawQuery() != null || origin.getRawFragment() != null) {
                throw new StartupException(platform, "E04: ConfigurationValueError", name);
            }
        } catch (URISyntaxException e) {
            throw new StartupException(platform, "E04: ConfigurationValueError", name);
        }
        for (String field : fields) {
            String path = URI.create(config.getString(field)).getRawPath();
            config.put(field, origin.resolve(path).toString());
        }
        LOGGER.info("Using {} for {}", origin, name);
    }

    public static void checkCore(JsonObject config) {
        URI origin = URI.create(config.getString(Const.Config.CoreAttestUrlProp)).resolve("/");
        var platform = EnclavePlatform.fromConfig(config.getString(Const.Config.EnclavePlatformProp));
        for (int attempt = 1; ; attempt++) {
            try {
                probeCore(origin);
                return;
            } catch (IOException e) {
                if (attempt == CORE_ATTEMPTS) {
                    throw new StartupException(platform, "E06: UID2ServicesUnreachableError", origin.toString(), e);
                }
                LOGGER.warn("Core probe to {} failed on attempt {} of {}. Retrying in {} s: {}", origin, attempt, CORE_ATTEMPTS, attempt, e.toString());
            }
            try {
                Thread.sleep(Duration.ofSeconds(attempt));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new StartupException(platform, "E06: UID2ServicesUnreachableError", origin.toString(), e);
            }
        }
    }

    private static void probeCore(URI origin) throws IOException {
        Proxy proxy = CloudUtils.defaultProxy;
        var connection = (HttpURLConnection) origin.toURL().openConnection(proxy == null ? Proxy.NO_PROXY : proxy);
        try {
            connection.setConnectTimeout(CORE_TIMEOUT_MS);
            connection.setReadTimeout(CORE_TIMEOUT_MS);
            connection.setInstanceFollowRedirects(false);
            if (connection.getResponseCode() < 0) throw new IOException("Invalid HTTP response");
        } finally {
            connection.disconnect();
        }
    }
}
