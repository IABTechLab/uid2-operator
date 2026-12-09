package com.uid2.operator.startup;

final class StartupException extends RuntimeException {
    StartupException(EnclavePlatform platform, String error, String field) {
        this(platform, error, field, null);
    }

    StartupException(EnclavePlatform platform, String error, String field, Throwable cause) {
        super(error + "\n" + field + "\nVisit " + platform.guideUrl + " for more details", cause);
    }
}
