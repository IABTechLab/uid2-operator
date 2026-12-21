package com.uid2.operator.startup;

import com.uid2.operator.Const;
import com.uid2.shared.cloud.CloudUtils;
import io.vertx.core.json.JsonObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.stream.Collectors;

public final class CoreProbe {
    private static final Logger LOGGER = LoggerFactory.getLogger(CoreProbe.class);
    private static final int CORE_TIMEOUT_MS = 5000;

    private CoreProbe() {
    }

    public static void check(JsonObject config) {
        URI origin = URI.create(config.getString(Const.Config.CoreAttestUrlProp)).resolve("/");
        var platform = EnclavePlatform.fromConfig(config.getString(Const.Config.EnclavePlatformProp));
        Proxy proxy = CloudUtils.defaultProxy;
        try {
            probeCore(origin, proxy);
        } catch (IOException e) {
            throw new StartupException(platform, StartupError.UID2_SERVICES_UNREACHABLE, describe(origin, proxy), e);
        }
        LOGGER.info("Validated connectivity to {}", origin);
    }

    // Behind a proxy (AWS Nitro) the proxy resolves the host, so there is no local address to report.
    private static String describe(URI origin, Proxy proxy) {
        if (proxy != null) return origin.toString();
        try {
            return origin + " (" + Arrays.stream(InetAddress.getAllByName(origin.getHost()))
                    .map(InetAddress::getHostAddress)
                    .collect(Collectors.joining(", ")) + ")";
        } catch (UnknownHostException e) {
            return origin + " (DNS lookup failed)";
        }
    }

    private static void probeCore(URI origin, Proxy proxy) throws IOException {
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
