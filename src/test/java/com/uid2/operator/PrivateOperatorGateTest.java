package com.uid2.operator;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class PrivateOperatorGateTest {
    @Test
    void privateRuleRunsOnlyWhenEnclavePlatformIsSet() {
        assertFalse(Main.isPrivateOperator(Map.of()));
        assertFalse(Main.isPrivateOperator(Map.of("enclave_platform", "")));
        assertTrue(Main.isPrivateOperator(Map.of("enclave_platform", "aws-nitro")));
    }
}
