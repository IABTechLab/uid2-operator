package com.uid2.operator.startup;

import com.uid2.operator.Const;
import com.uid2.shared.cloud.CloudUtils;
import io.vertx.core.json.JsonObject;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;

public final class CoreProbe {
    private static final int CORE_TIMEOUT_MS = 5000;

    private CoreProbe() {
    }

    public static void check(JsonObject config) {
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
