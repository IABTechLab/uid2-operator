package com.uid2.operator.startup;

import com.uid2.operator.Const;
import com.uid2.operator.model.IdentityScope;
import com.uid2.shared.secure.Environment;
import io.vertx.core.json.JsonObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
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
    private static final Pattern KEY = Pattern.compile("(?:UID2|EUID)-.-(?<env>[IPL])-\\d+-.*");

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
        var deployment = Environment.fromString(required(inputs, "DEPLOYMENT_ENVIRONMENT", platform));
        if (deployment == null) {
            throw new StartupException(platform, "E04: ConfigurationValueError", "DEPLOYMENT_ENVIRONMENT");
        }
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
        boolean newKeyFormat = match.matches(); // false for legacy and T keys, which have no environment letter
        boolean valid = switch (environment) {
            case Local -> newKeyFormat && match.group("env").equals("L");
            case Integration -> !newKeyFormat || match.group("env").equals("I");
            case Production -> !newKeyFormat || match.group("env").equals("P");
        };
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
}
