package com.uid2.operator.startup;

import com.uid2.operator.Const;
import org.apache.commons.codec.digest.DigestUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

final class InstanceIdPrefix {
    private static final Logger LOGGER = LoggerFactory.getLogger(InstanceIdPrefix.class);
    private static final Pattern VERSION = Pattern.compile(":(?<version>\\d+\\.\\d+\\.\\d+)");
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    @FunctionalInterface
    interface Metadata {
        String get(String field) throws IOException;
    }

    private final Metadata metadata;
    private final Clock clock;

    InstanceIdPrefix() {
        this(InstanceIdPrefix::fetchMetadata, Clock.systemDefaultZone());
    }

    InstanceIdPrefix(Metadata metadata, Clock clock) {
        this.metadata = metadata;
        this.clock = clock;
    }

    Map<String, String> withPrefix(EnclavePlatform platform, Map<String, String> inputs) {
        return switch (platform) {
            case AWS_NITRO -> inputs;
            case GCP_OIDC -> copyWithPrefix(inputs, gcpPrefix());
            case AZURE_CC -> {
                String version = inputs.getOrDefault("IMAGE_VERSION", "unknown");
                yield copyWithPrefix(inputs, "azr-" + hash(LocalTime.now(clock).format(TIME)) + "-" + version);
            }
        };
    }

    private static Map<String, String> copyWithPrefix(Map<String, String> inputs, String prefix) {
        var copy = new HashMap<>(inputs);
        copy.put(Const.Config.UidInstanceIdPrefixProp, prefix);
        return copy;
    }

    private String gcpPrefix() {
        String id = readMetadata("id");
        var match = VERSION.matcher(readMetadata("attributes/tee-image-reference"));
        String version = match.find() ? match.group("version") : "unknown";
        return "gcp-" + (id.isEmpty() ? "unknown" : hash(id)) + "-" + version;
    }

    private String readMetadata(String field) {
        try {
            String value = metadata.get(field).strip();
            if (!value.isEmpty()) return value;
            LOGGER.warn("Empty GCP instance metadata for {}", field);
        } catch (IOException e) {
            LOGGER.warn("Could not read GCP instance metadata for {}", field, e);
        }
        return "";
    }

    private static String hash(String id) {
        return DigestUtils.sha256Hex(id).substring(0, 6);
    }

    private static String fetchMetadata(String field) throws IOException {
        var uri = URI.create("http://169.254.169.254/computeMetadata/v1/instance/" + field);
        var connection = (HttpURLConnection) uri.toURL().openConnection(Proxy.NO_PROXY);
        try {
            connection.setRequestProperty("Metadata-Flavor", "Google");
            connection.setConnectTimeout(2000);
            connection.setReadTimeout(2000);
            connection.setInstanceFollowRedirects(false);
            if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
                throw new IOException("Metadata returned HTTP " + connection.getResponseCode());
            }
            try (var body = connection.getInputStream()) {
                return new String(body.readAllBytes(), StandardCharsets.UTF_8);
            }
        } finally {
            connection.disconnect();
        }
    }
}
