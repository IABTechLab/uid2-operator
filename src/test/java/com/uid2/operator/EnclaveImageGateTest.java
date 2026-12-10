package com.uid2.operator;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class EnclaveImageGateTest {
    @Test
    void isEnclaveImageOnlyWhenEnclavePlatformIsSet() {
        assertFalse(Main.isEnclaveImage(Map.of()));
        assertFalse(Main.isEnclaveImage(Map.of("enclave_platform", "")));
        assertTrue(Main.isEnclaveImage(Map.of("enclave_platform", "aws-nitro")));
    }
}
