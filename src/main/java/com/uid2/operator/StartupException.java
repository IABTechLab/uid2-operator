package com.uid2.operator;

import java.util.Map;

final class StartupException extends RuntimeException {
    private static final Map<String, String> GUIDES = Map.of(
            "aws-nitro", "operator-guide-aws-marketplace",
            "azure-cc", "operator-guide-azure-enclave",
            "gcp-oidc", "operator-private-gcp-confidential-space");

    StartupException(String platform, String error, String field) {
        super(error + "\n" + field + "\nVisit https://unifiedid.com/docs/guides/"
                + GUIDES.getOrDefault(platform, "operator-guide-aws-marketplace") + "#uid2-operator-error-codes for more details");
    }
}
