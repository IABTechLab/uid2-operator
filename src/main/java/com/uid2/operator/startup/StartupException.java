package com.uid2.operator.startup;

final class StartupException extends RuntimeException {
    StartupException(EnclavePlatform platform, StartupError error, String detail) {
        this(platform, error, detail, null);
    }

    StartupException(EnclavePlatform platform, StartupError error, String detail, Throwable cause) {
        super(error.message + "\n" + detail + "\nVisit " + platform.guideUrl + " for more details", cause);
    }
}
