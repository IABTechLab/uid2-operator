package com.uid2.operator.startup;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class InstanceIdPrefixTest {
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-01-01T12:34:56Z"), ZoneOffset.UTC);
    private static final InstanceIdPrefix NO_METADATA = new InstanceIdPrefix(field -> fail("unexpected metadata request"), CLOCK);

    @ParameterizedTest
    @CsvSource({
            "12345, us-docker.pkg.dev/project/repo/operator:1.2.3-gcp-oidc, gcp-599447-1.2.3",
            "12345, operator@sha256:abcd,                                   gcp-599447-unknown",
            "12345, '',                                                     gcp-599447-unknown",
            "'',    image:1.2.3,                                            gcp-unknown-1.2.3",
            "'',    '',                                                     gcp-unknown-unknown"})
    void gcpUsesInstanceIdAndImageTag(String id, String image, String expected) {
        var metadata = Map.of("id", id, "attributes/tee-image-reference", image);
        var prefix = new InstanceIdPrefix(metadata::get, CLOCK);
        assertEquals(Optional.of(expected), prefix.resolve(EnclavePlatform.GCP_OIDC, Map.of()));
    }

    @Test
    void gcpFallsBackWhenMetadataIsUnavailable() {
        var prefix = new InstanceIdPrefix(field -> { throw new IOException("unavailable"); }, CLOCK);
        assertEquals(Optional.of("gcp-unknown-unknown"), prefix.resolve(EnclavePlatform.GCP_OIDC, Map.of()));
    }

    @Test
    void azureUsesStartTimeAndImageVersion() {
        assertEquals(Optional.of("azr-c10041-1.2.3"),
                NO_METADATA.resolve(EnclavePlatform.AZURE_CC, Map.of("IMAGE_VERSION", "1.2.3")));
    }

    @Test
    void azureFallsBackWithoutImageVersion() {
        assertEquals(Optional.of("azr-c10041-unknown"), NO_METADATA.resolve(EnclavePlatform.AZURE_CC, Map.of()));
    }

    @Test
    void awsKeepsHostSuppliedPrefix() {
        assertEquals(Optional.of("host"), NO_METADATA.resolve(EnclavePlatform.AWS_NITRO,
                Map.of("uid_instance_id_prefix", "host", "IMAGE_VERSION", "1.2.3")));
    }

    @Test
    void awsHasNoPrefixWithoutHostValue() {
        assertEquals(Optional.empty(), NO_METADATA.resolve(EnclavePlatform.AWS_NITRO, Map.of()));
    }
}
