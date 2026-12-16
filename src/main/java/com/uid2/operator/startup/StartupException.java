package com.uid2.operator.startup;

final class StartupException extends RuntimeException {
    StartupException(EnclavePlatform platform, StartupError error, String field) {
        this(platform, error, field, null);
    }

    StartupException(EnclavePlatform platform, StartupError error, String field, Throwable cause) {
        super(error.message + "\n" + field + "\nVisit " + platform.guideUrl + " for more details", cause);
    }
}
