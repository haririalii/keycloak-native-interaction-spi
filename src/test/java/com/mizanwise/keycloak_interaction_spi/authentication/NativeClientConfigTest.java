package com.mizanwise.keycloak_interaction_spi.authentication;

import org.junit.jupiter.api.Test;
import org.keycloak.models.ClientModel;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class NativeClientConfigTest {

    @Test
    void usesSecureDefaultsWhenAttributesAreMissing() {
        NativeClientConfig config = NativeClientConfig.from(clientWithAttributes(Map.of()));

        assertFalse(config.enabled());
        assertTrue(config.requireAttestation());
        assertTrue(config.requireDeviceBinding());
        assertFalse(config.requireTotp());
        assertEquals(300L, config.transactionTtlSeconds());
        assertEquals(60L, config.interactionCodeTtlSeconds());
    }

    @Test
    void readsPerClientAttributes() {
        NativeClientConfig config = NativeClientConfig.from(clientWithAttributes(Map.of(
                NativeClientConfig.ENABLED, "true",
                NativeClientConfig.REQUIRE_ATTESTATION, "false",
                NativeClientConfig.REQUIRE_DEVICE_BINDING, "false",
                NativeClientConfig.REQUIRE_TOTP, "true",
                NativeClientConfig.TRANSACTION_TTL, "120",
                NativeClientConfig.INTERACTION_CODE_TTL, "30"
        )));

        assertTrue(config.enabled());
        assertFalse(config.requireAttestation());
        assertFalse(config.requireDeviceBinding());
        assertTrue(config.requireTotp());
        assertEquals(120L, config.transactionTtlSeconds());
        assertEquals(30L, config.interactionCodeTtlSeconds());
    }

    @Test
    void fallsBackForInvalidNumbersAndOversizedInteractionCodeTtl() {
        NativeClientConfig config = NativeClientConfig.from(clientWithAttributes(Map.of(
                NativeClientConfig.TRANSACTION_TTL, "-1",
                NativeClientConfig.INTERACTION_CODE_TTL, "999"
        )));

        assertEquals(300L, config.transactionTtlSeconds());
        assertEquals(60L, config.interactionCodeTtlSeconds());
    }

    @Test
    void clampsInteractionCodeTtlToTransactionTtlWhenDefaultWouldStillExceedIt() {
        NativeClientConfig config = NativeClientConfig.from(clientWithAttributes(Map.of(
                NativeClientConfig.TRANSACTION_TTL, "30",
                NativeClientConfig.INTERACTION_CODE_TTL, "45"
        )));

        assertEquals(30L, config.transactionTtlSeconds());
        assertEquals(30L, config.interactionCodeTtlSeconds());
    }

    private ClientModel clientWithAttributes(Map<String, String> attributes) {
        Map<String, String> values = new HashMap<>(attributes);
        return (ClientModel) Proxy.newProxyInstance(
                ClientModel.class.getClassLoader(),
                new Class<?>[]{ClientModel.class},
                (proxy, method, args) -> {
                    if ("getAttribute".equals(method.getName())) {
                        return values.get((String) args[0]);
                    }
                    if ("setAttribute".equals(method.getName())) {
                        values.put((String) args[0], (String) args[1]);
                        return null;
                    }
                    if ("hashCode".equals(method.getName())) {
                        return System.identityHashCode(proxy);
                    }
                    if ("equals".equals(method.getName())) {
                        return proxy == args[0];
                    }
                    if ("toString".equals(method.getName())) {
                        return "ClientModelProxy";
                    }
                    throw new UnsupportedOperationException(method.getName());
                }
        );
    }
}
