package com.uid2.operator;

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
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class PrivateOperatorConfig {
    private static final Logger LOGGER = LoggerFactory.getLogger(PrivateOperatorConfig.class);
    static final List<String> CORE_URLS = List.of("core_attest_url", "sites_metadata_path", "clients_metadata_path",
            "client_side_keypairs_metadata_path", "keysets_metadata_path", "keyset_keys_metadata_path",
            "salts_metadata_path", "services_metadata_path", "service_links_metadata_path",
            "cloud_encryption_keys_metadata_path", "runtime_config_metadata_path");
    static final List<String> OPTOUT_URLS = List.of("optout_metadata_path", "optout_api_uri");
    private static final Pattern KEY = Pattern.compile("(?:UID2|EUID)-(.)-([IPL])-\\d+-.*");

    static JsonObject load(Path directory, Map<String, String> inputs) throws Exception {
        String platform = inputs.get(Const.Config.EnclavePlatformProp);
        String environment = inputs.getOrDefault("DEPLOYMENT_ENVIRONMENT", inputs.get("environment"));
        if (environment == null || environment.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", "environment");
        }
        String scope = inputs.getOrDefault("IDENTITY_SCOPE", "").toLowerCase(Locale.ROOT);
        if (!Set.of("integ", "prod", "local").contains(environment)) {
            throw new StartupException(platform, "E04: ConfigurationValueError", "environment");
        }
        if (!Set.of("uid2", "euid").contains(scope)) {
            throw new StartupException(platform, "E04: ConfigurationValueError", "IDENTITY_SCOPE");
        }

        JsonObject config = read(directory.resolve("default-config.json"))
                .mergeIn(read(directory.resolve(scope + "-" + environment + "-config.json")));
        config.put(Const.Config.EnclavePlatformProp, platform);
        if (inputs.containsKey("uid_instance_id_prefix")) {
            config.put("uid_instance_id_prefix", inputs.get("uid_instance_id_prefix"));
        }
        switch (platform) {
            case "aws-nitro" -> config.put(Const.Config.CoreApiTokenProp, inputs.get("operator_key"));
            case "gcp-oidc" -> config.put(Const.Config.GcpSecretVersionNameProp, required(inputs, "API_TOKEN_SECRET_NAME"));
            case "azure-cc" -> config.put(Const.Config.AzureVaultNameProp, required(inputs, "VAULT_NAME"))
                    .put(Const.Config.AzureSecretNameProp, required(inputs, "OPERATOR_KEY_SECRET_NAME"));
            default -> throw new StartupException(platform, "E04: ConfigurationValueError", Const.Config.EnclavePlatformProp);
        }
        String key = Main.retrieveOperatorKey(config);
        if (key == null || key.isBlank()) {
            throw new StartupException(platform, "E03: ConfigurationMissingError", "operator_key");
        }
        var match = KEY.matcher(key);
        if (environment.equals("local")) {
            if (!match.matches() || !match.group(1).equals("O") || !match.group(2).equals("L")) {
                throw new StartupException(platform, "E05: OperatorKeyValidationError", "operator_key");
            }
            replaceOrigin(config, CORE_URLS, inputs, "CORE_BASE_URL");
            replaceOrigin(config, OPTOUT_URLS, inputs, "OPTOUT_BASE_URL");
        } else {
            String expected = environment.equals("integ") ? "I" : "P";
            if (match.matches() && !match.group(2).equals(expected)) {
                throw new StartupException(platform, "E05: OperatorKeyValidationError", "operator_key");
            }
            if (inputs.containsKey("CORE_BASE_URL") || inputs.containsKey("OPTOUT_BASE_URL")) {
                LOGGER.warn("CORE_BASE_URL and OPTOUT_BASE_URL overrides are ignored outside local");
            }
        }
        return config.put(Const.Config.CoreApiTokenProp, key);
    }

    private static String required(Map<String, String> inputs, String name) {
        String value = inputs.get(name);
        if (value == null || value.isBlank()) {
            throw new StartupException(inputs.get(Const.Config.EnclavePlatformProp), "E03: ConfigurationMissingError", name);
        }
        return value;
    }

    private static JsonObject read(Path path) throws IOException {
        return new JsonObject(Files.readString(path));
    }

    private static void replaceOrigin(JsonObject config, List<String> fields, Map<String, String> inputs, String name) {
        URI origin;
        try {
            origin = new URI(inputs.getOrDefault(name, "")).parseServerAuthority();
            if (!("http".equalsIgnoreCase(origin.getScheme()) || "https".equalsIgnoreCase(origin.getScheme()))
                    || origin.getHost() == null || origin.getRawAuthority().endsWith(":")
                    || origin.getPort() == 0 || origin.getPort() > 65535 || origin.getUserInfo() != null
                    || !origin.getRawPath().isEmpty() || origin.getRawQuery() != null || origin.getRawFragment() != null) {
                throw new StartupException(inputs.get(Const.Config.EnclavePlatformProp), "E04: ConfigurationValueError", name);
            }
        } catch (URISyntaxException e) {
            throw new StartupException(inputs.get(Const.Config.EnclavePlatformProp), "E04: ConfigurationValueError", name);
        }
        for (String field : fields) {
            String path = URI.create(config.getString(field)).getRawPath();
            config.put(field, origin.resolve(path).toString());
        }
        LOGGER.info("Using {} for {}", origin, name);
    }

    static void checkCore(JsonObject config) {
        URI origin = URI.create(config.getString(Const.Config.CoreAttestUrlProp)).resolve("/");
        HttpURLConnection connection = null;
        try {
            Proxy proxy = CloudUtils.defaultProxy;
            connection = (HttpURLConnection) origin.toURL().openConnection(proxy == null ? Proxy.NO_PROXY : proxy);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(5000);
            connection.setInstanceFollowRedirects(false);
            if (connection.getResponseCode() < 0) throw new IOException("Invalid HTTP response");
        } catch (IOException e) {
            throw new StartupException(config.getString(Const.Config.EnclavePlatformProp), "E06: UID2ServicesUnreachableError", origin.toString());
        } finally {
            if (connection != null) connection.disconnect();
        }
    }
}
