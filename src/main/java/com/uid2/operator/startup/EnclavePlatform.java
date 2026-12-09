package com.uid2.operator.startup;

import com.uid2.operator.Const;

enum EnclavePlatform {
    AWS_NITRO("aws-nitro", "operator-guide-aws-marketplace"),
    GCP_OIDC("gcp-oidc", "operator-private-gcp-confidential-space"),
    AZURE_CC("azure-cc", "operator-guide-azure-enclave");

    final String configValue;
    final String guideUrl;

    EnclavePlatform(String configValue, String guide) {
        this.configValue = configValue;
        this.guideUrl = "https://unifiedid.com/docs/guides/" + guide + "#uid2-operator-error-codes";
    }

    static EnclavePlatform fromConfig(String value) {
        for (var platform : values()) {
            if (platform.configValue.equals(value)) return platform;
        }
        throw new StartupException(AWS_NITRO, "E04: ConfigurationValueError", Const.Config.EnclavePlatformProp);
    }
}
