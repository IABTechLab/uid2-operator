package com.uid2.operator.startup;

enum StartupError {
    OPERATOR_KEY_NOT_FOUND("E02: OperatorKeyNotFoundError"),
    CONFIGURATION_MISSING("E03: ConfigurationMissingError"),
    CONFIGURATION_VALUE("E04: ConfigurationValueError"),
    OPERATOR_KEY_VALIDATION("E05: OperatorKeyValidationError"),
    UID2_SERVICES_UNREACHABLE("E06: UID2ServicesUnreachableError"),
    OPERATOR_KEY_PERMISSION("E08: OperatorKeyPermissionError");

    final String message;

    StartupError(String message) {
        this.message = message;
    }
}
