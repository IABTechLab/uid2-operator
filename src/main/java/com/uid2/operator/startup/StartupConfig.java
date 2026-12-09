package com.uid2.operator.startup;

import io.vertx.core.json.JsonObject;

public record StartupConfig(JsonObject config, String operatorKey) {}
