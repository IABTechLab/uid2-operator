package com.uid2.operator.startup;

import com.uid2.enclave.OperatorKeyRetrievalException;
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
    private static final String DEPLOYMENT_ENVIRONMENT = "DEPLOYMENT_ENVIRONMENT";
    private static final String OPERATOR_KEY = "operator_key";
    private static final String API_TOKEN_SECRET_NAME = "API_TOKEN_SECRET_NAME";
    private static final String VAULT_NAME = "VAULT_NAME";
    private static final String OPERATOR_KEY_SECRET_NAME = "OPERATOR_KEY_SECRET_NAME";
    private static final String DEBUG_MODE = "DEBUG_MODE";
    private static final String SKIP_VALIDATIONS = "SKIP_VALIDATIONS";
    private static final String CORE_BASE_URL = "CORE_BASE_URL";
    private static final String OPTOUT_BASE_URL = "OPTOUT_BASE_URL";
    private static final String IDENTITY_SCOPE = "IDENTITY_SCOPE";
    static final List<String> CORE_URLS = List.of(Const.Config.CoreAttestUrlProp, Const.Config.SitesMetadataPathProp,
            Const.Config.ClientsMetadataPathProp, Const.Config.ClientSideKeypairsMetadataPathProp,
            Const.Config.KeysetsMetadataPathProp, Const.Config.KeysetKeysMetadataPathProp,
            Const.Config.SaltsMetadataPathProp, Const.Config.ServiceMetadataPathProp,
            Const.Config.ServiceLinkMetadataPathProp, Const.Config.CloudEncryptionKeysMetadataPathProp,
            Const.Config.RuntimeConfigMetadataPathProp);
    static final List<String> OPTOUT_URLS = List.of(Const.Config.OptOutMetadataPathProp, Const.Config.OptOutApiUriProp);
    private static final Pattern GCP_SECRET_VERSION =
            Pattern.compile("projects/[^/]+(?:/locations/[^/]+)?/secrets/[^/]+/versions/[^/]+");
    private static final Pattern KEY = Pattern.compile("(?:UID2|EUID)-.-(?<env>[IPL])-\\d+-.*");

    @FunctionalInterface
    public interface KeyRetriever {
        String retrieve(JsonObject config) throws Exception;
    }

    private final Map<String, String> inputs;
    private final EnclavePlatform platform;
    private final JsonObject platformInputs;
    private final Environment environment;
    private final IdentityScope scope;
    private final URI coreOrigin;   // only set in local
    private final URI optoutOrigin; // only set in local

    // Checks every input. No file or network access happens here.
    private EnclaveImageConfig(Map<String, String> inputs) {
        this.inputs = inputs;
        this.platform = EnclavePlatform.fromConfig(inputs.get(Const.Config.EnclavePlatformProp));
        this.environment = parseEnvironment();
        this.scope = parseScope();
        boolean local = environment == Environment.Local;
        this.coreOrigin = local ? parseOrigin(CORE_BASE_URL) : null;
        this.optoutOrigin = local ? parseOrigin(OPTOUT_BASE_URL) : null;
        this.platformInputs = parsePlatformInputs();
        if (platform != EnclavePlatform.AWS_NITRO && (Boolean.parseBoolean(inputs.get(DEBUG_MODE))
                || Boolean.parseBoolean(inputs.get(SKIP_VALIDATIONS)))) {
            LOGGER.warn(DEBUG_MODE + " and " + SKIP_VALIDATIONS + " are ignored");
        }
        if (!local && (inputs.containsKey(CORE_BASE_URL) || inputs.containsKey(OPTOUT_BASE_URL))) {
            LOGGER.warn(CORE_BASE_URL + " and " + OPTOUT_BASE_URL + " overrides are ignored outside local");
        }
    }

    public static JsonObject load(Path directory, Map<String, String> inputs, KeyRetriever keyRetriever) throws Exception {
        return load(directory, inputs, keyRetriever, new InstanceIdPrefix());
    }

    static JsonObject load(Path directory, Map<String, String> inputs, KeyRetriever keyRetriever,
                           InstanceIdPrefix prefix) throws Exception {
        return new EnclaveImageConfig(inputs).build(directory, keyRetriever, prefix);
    }

    // Reads the image's config files, resolves the instance prefix, then fetches and checks the operator key.
    private JsonObject build(Path directory, KeyRetriever keyRetriever, InstanceIdPrefix prefix) throws Exception {
        var config = readBakedConfig(directory).mergeIn(platformInputs);
        prefix.resolve(platform, inputs).ifPresent(value -> config.put(Const.Config.UidInstanceIdPrefixProp, value));
        if (coreOrigin != null) {
            replaceOrigin(config, CORE_URLS, coreOrigin, CORE_BASE_URL);
            replaceOrigin(config, OPTOUT_URLS, optoutOrigin, OPTOUT_BASE_URL);
        }
        String key = retrieveKey(keyRetriever, config);
        validateKey(key);
        return config.put(Const.Config.CoreApiTokenProp, key);
    }

    private String retrieveKey(KeyRetriever keyRetriever, JsonObject config) throws Exception {
        try {
            return keyRetriever.retrieve(config);
        } catch (OperatorKeyRetrievalException e) {
            var error = switch (e.getReason()) {
                case NOT_FOUND -> StartupError.OPERATOR_KEY_NOT_FOUND;
                case PERMISSION_DENIED -> StartupError.OPERATOR_KEY_PERMISSION;
            };
            throw new StartupException(platform, error, e.getMessage(), e);
        }
    }

    private Environment parseEnvironment() {
        var environment = Environment.fromString(required(DEPLOYMENT_ENVIRONMENT));
        if (environment == null) {
            throw new StartupException(platform, StartupError.CONFIGURATION_VALUE, DEPLOYMENT_ENVIRONMENT);
        }
        return environment;
    }

    private IdentityScope parseScope() {
        try {
            return IdentityScope.valueOf(inputs.getOrDefault(IDENTITY_SCOPE, ""));
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("Unsupported " + IDENTITY_SCOPE + " in image: " + inputs.get(IDENTITY_SCOPE));
        }
    }

    private URI parseOrigin(String name) {
        try {
            URI origin = new URI(inputs.getOrDefault(name, "")).parseServerAuthority();
            if (("http".equalsIgnoreCase(origin.getScheme()) || "https".equalsIgnoreCase(origin.getScheme()))
                    && origin.getHost() != null && origin.getUserInfo() == null
                    && origin.getRawPath().isEmpty() && origin.getRawQuery() == null && origin.getRawFragment() == null) {
                return origin;
            }
        } catch (URISyntaxException ignored) {
        }
        throw new StartupException(platform, StartupError.CONFIGURATION_VALUE, name);
    }

    private JsonObject readBakedConfig(Path directory) throws IOException {
        String filename = scope.name().toLowerCase(Locale.ROOT) + "-" + environment.getName();
        return read(directory.resolve("default-config.json")).mergeIn(read(directory.resolve(filename + "-config.json")));
    }

    private JsonObject parsePlatformInputs() {
        var platformInputs = new JsonObject().put(Const.Config.EnclavePlatformProp, platform.configValue);
        switch (platform) {
            case AWS_NITRO -> platformInputs.put(Const.Config.CoreApiTokenProp, required(OPERATOR_KEY));
            case GCP_OIDC -> {
                String name = required(API_TOKEN_SECRET_NAME);
                if (!GCP_SECRET_VERSION.matcher(name).matches()) {
                    throw new StartupException(platform, StartupError.CONFIGURATION_VALUE, API_TOKEN_SECRET_NAME);
                }
                platformInputs.put(Const.Config.GcpSecretVersionNameProp, name);
            }
            case AZURE_CC -> platformInputs.put(Const.Config.AzureVaultNameProp, required(VAULT_NAME))
                    .put(Const.Config.AzureSecretNameProp, required(OPERATOR_KEY_SECRET_NAME));
        }
        return platformInputs;
    }

    private void validateKey(String key) {
        if (key == null || key.isBlank()) {
            throw new StartupException(platform, StartupError.CONFIGURATION_MISSING, OPERATOR_KEY);
        }
        var match = KEY.matcher(key);
        boolean newKeyFormat = match.matches(); // false for legacy and T keys, which have no environment letter
        boolean valid = switch (environment) {
            case Local -> newKeyFormat && match.group("env").equals("L");
            case Integration -> !newKeyFormat || match.group("env").equals("I");
            case Production -> !newKeyFormat || match.group("env").equals("P");
        };
        if (!valid) {
            throw new StartupException(platform, StartupError.OPERATOR_KEY_VALIDATION, OPERATOR_KEY);
        }
    }

    private String required(String name) {
        String value = inputs.get(name);
        if (value == null || value.isBlank()) {
            throw new StartupException(platform, StartupError.CONFIGURATION_MISSING, name);
        }
        return value;
    }

    private static void replaceOrigin(JsonObject config, List<String> fields, URI origin, String name) {
        for (String field : fields) {
            String path = URI.create(config.getString(field)).getRawPath();
            config.put(field, origin.resolve(path).toString());
        }
        LOGGER.info("Using {} for {}", origin, name);
    }

    private static JsonObject read(Path path) throws IOException {
        return new JsonObject(Files.readString(path));
    }
}
