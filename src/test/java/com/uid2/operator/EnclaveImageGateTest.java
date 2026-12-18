package com.uid2.operator;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class EnclaveImageGateTest {
    @Test
    void detectsEnclavePlatformWithoutImageFlag() {
        assertFalse(Main.isEnclaveImage(false, Map.of()));
        assertFalse(Main.isEnclaveImage(false, Map.of("enclave_platform", "")));
        assertTrue(Main.isEnclaveImage(false, Map.of("enclave_platform", "aws-nitro")));
    }

    @Test
    void enclaveImageFlagPreventsFallbackWhenPlatformIsMissingOrEmpty() {
        assertTrue(Main.isEnclaveImage(true, Map.of()));
        assertTrue(Main.isEnclaveImage(true, Map.of("enclave_platform", "")));
    }
}
