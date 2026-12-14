package com.uid2.operator.startup;

import com.uid2.operator.Const;
import com.uid2.operator.model.IdentityScope;
import com.uid2.shared.cloud.CloudUtils;
import com.uid2.shared.secure.Environment;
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
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

public final class EnclaveImageConfig {
    private static final Logger LOGGER = LoggerFactory.getLogger(EnclaveImageConfig.class);
    static final List<String> CORE_URLS = List.of(Const.Config.CoreAttestUrlProp, Const.Config.SitesMetadataPathProp,
            Const.Config.ClientsMetadataPathProp, Const.Config.ClientSideKeypairsMetadataPathProp,
            Const.Config.KeysetsMetadataPathProp, Const.Config.KeysetKeysMetadataPathProp,
            Const.Config.SaltsMetadataPathProp, Const.Config.ServiceMetadataPathProp,
            Const.Config.ServiceLinkMetadataPathProp, Const.Config.CloudEncryptionKeysMetadataPathProp,
            Const.Config.RuntimeConfigMetadataPathProp);
    static final List<String> OPTOUT_URLS = List.of(Const.Config.OptOutMetadataPathProp, Const.Config.OptOutApiUriProp);
    private static final Pattern KEY = Pattern.compile("(?:UID2|EUID)-(.)-([IPL])-\\d+-.*");

    private static final int CORE_TIMEOUT_MS = 5000;

    @FunctionalInterface
    public interface KeyRetriever {
        String retrieve(JsonObject config) throws Exception;
    }

    private record Deployment(IdentityScope scope, Environment environment) {}

    public static JsonObject load(Path directory, Map<String, String> inputs, KeyRetriever keyRetriever) throws Exception {
        var platform = EnclavePlatform.fromConfig(inputs.get(Const.Config.EnclavePlatformProp));
        var deployment = resolveDeployment(inputs, platform);
        var config = readBakedConfig(directory, deployment);
        applyPlatformInputs(config, inputs, platform);
        applyLocalOverrides(config, inputs, deployment.environment(), platform);
        String key = validateKey(keyRetriever.retrieve(config), deployment.environment(), platform);
        return config.put(Const.Config.CoreApiTokenProp, key);
    }

    private static Deployment resolveDeployment(Map<String, String> inputs, EnclavePlatform platform) {
        String environment = inputs.getOrDefault("DEPLOYMENT_ENVIRONMENT", inputs.get("environment"));
        if (environment == null || environment.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", "environment");
        }
        var deployment = Arrays.stream(Environment.values())
                .filter(e -> e.getName().equals(environment)).findFirst()
                .orElseThrow(() -> new StartupException(platform, "E04: ConfigurationValueError", "environment"));
        try {
            var scope = IdentityScope.valueOf(inputs.getOrDefault("IDENTITY_SCOPE", ""));
            return new Deployment(scope, deployment);
        } catch (IllegalArgumentException e) {
            throw new StartupException(platform, "E04: ConfigurationValueError", "IDENTITY_SCOPE");
        }
    }

    private static JsonObject readBakedConfig(Path directory, Deployment deployment) throws IOException {
        String filename = deployment.scope().name().toLowerCase(Locale.ROOT) + "-" + deployment.environment().getName();
        return read(directory.resolve("default-config.json")).mergeIn(read(directory.resolve(filename + "-config.json")));
    }

    private static void applyPlatformInputs(JsonObject config, Map<String, String> inputs, EnclavePlatform platform) {
        config.put(Const.Config.EnclavePlatformProp, platform.configValue);
        if (inputs.containsKey(Const.Config.UidInstanceIdPrefixProp)) {
            config.put(Const.Config.UidInstanceIdPrefixProp, inputs.get(Const.Config.UidInstanceIdPrefixProp));
        }
        switch (platform) {
            case AWS_NITRO -> config.put(Const.Config.CoreApiTokenProp, required(inputs, "operator_key", platform));
            case GCP_OIDC -> config.put(Const.Config.GcpSecretVersionNameProp, required(inputs, "API_TOKEN_SECRET_NAME", platform));
            case AZURE_CC -> config.put(Const.Config.AzureVaultNameProp, required(inputs, "VAULT_NAME", platform))
                    .put(Const.Config.AzureSecretNameProp, required(inputs, "OPERATOR_KEY_SECRET_NAME", platform));
        }
    }

    private static String validateKey(String key, Environment environment, EnclavePlatform platform) {
        if (key == null || key.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", "operator_key");
        }
        var match = KEY.matcher(key);
        boolean local = environment == Environment.Local;
        boolean valid;
        if (!match.matches()) {
            valid = !local; // legacy and T keys pass outside local
        } else {
            boolean letterMatches = environment.name().charAt(0) == match.group(2).charAt(0);
            valid = letterMatches && (!local || "O".equals(match.group(1)));
        }
        if (!valid) {
            throw new StartupException(platform, "E05: OperatorKeyValidationError", "operator_key");
        }
        return key;
    }

    private static void applyLocalOverrides(JsonObject config, Map<String, String> inputs,
                                            Environment environment, EnclavePlatform platform) {
        if (environment == Environment.Local) {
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
        URI origin = parseOrigin(inputs.getOrDefault(name, ""), name, platform);
        for (String field : fields) {
            String path = URI.create(config.getString(field)).getRawPath();
            config.put(field, origin.resolve(path).toString());
        }
        LOGGER.info("Using {} for {}", origin, name);
    }

    private static URI parseOrigin(String value, String name, EnclavePlatform platform) {
        try {
            URI origin = new URI(value).parseServerAuthority();
            if (("http".equalsIgnoreCase(origin.getScheme()) || "https".equalsIgnoreCase(origin.getScheme()))
                    && origin.getHost() != null && origin.getUserInfo() == null
                    && origin.getRawPath().isEmpty() && origin.getRawQuery() == null && origin.getRawFragment() == null) {
                return origin;
            }
        } catch (URISyntaxException ignored) {
        }
        throw new StartupException(platform, "E04: ConfigurationValueError", name);
    }

    public static void checkCore(JsonObject config) {
        URI origin = URI.create(config.getString(Const.Config.CoreAttestUrlProp)).resolve("/");
        var platform = EnclavePlatform.fromConfig(config.getString(Const.Config.EnclavePlatformProp));
        try {
            probeCore(origin);
        } catch (IOException e) {
            throw new StartupException(platform, "E06: UID2ServicesUnreachableError", origin.toString(), e);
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
