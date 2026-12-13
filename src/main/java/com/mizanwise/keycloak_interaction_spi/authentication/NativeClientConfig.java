package com.mizanwise.keycloak_interaction_spi.authentication;

import org.keycloak.models.ClientModel;

public record NativeClientConfig(
        boolean enabled,
        boolean requireAttestation,
        boolean requireDeviceBinding,
        boolean requireTotp,
        long transactionTtlSeconds,
        long interactionCodeTtlSeconds
) {

    public static final String ENABLED = "nativeInteractionEnabled";
    public static final String REQUIRE_ATTESTATION = "nativeInteractionRequireAttestation";
    public static final String REQUIRE_DEVICE_BINDING = "nativeInteractionRequireDeviceBinding";
    public static final String REQUIRE_TOTP = "nativeInteractionRequireTotp";
    public static final String TRANSACTION_TTL = "nativeInteractionTransactionTtl";
    public static final String INTERACTION_CODE_TTL = "nativeInteractionInteractionCodeTtl";

    public static final boolean DEFAULT_ENABLED = false;
    public static final boolean DEFAULT_REQUIRE_ATTESTATION = true;
    public static final boolean DEFAULT_REQUIRE_DEVICE_BINDING = true;
    public static final boolean DEFAULT_REQUIRE_TOTP = false;
    public static final long DEFAULT_TRANSACTION_TTL = 300L;
    public static final long DEFAULT_INTERACTION_CODE_TTL = 60L;

    public static NativeClientConfig from(ClientModel client) {
        long transactionTtl = getPositiveLongAttribute(client, TRANSACTION_TTL, DEFAULT_TRANSACTION_TTL);
        long interactionCodeTtl = getPositiveLongAttribute(client, INTERACTION_CODE_TTL, DEFAULT_INTERACTION_CODE_TTL);
        if (interactionCodeTtl > transactionTtl) {
            interactionCodeTtl = DEFAULT_INTERACTION_CODE_TTL <= transactionTtl
                    ? DEFAULT_INTERACTION_CODE_TTL
                    : transactionTtl;
        }

        return new NativeClientConfig(
                getBooleanAttribute(client, ENABLED, DEFAULT_ENABLED),
                getBooleanAttribute(client, REQUIRE_ATTESTATION, DEFAULT_REQUIRE_ATTESTATION),
                getBooleanAttribute(client, REQUIRE_DEVICE_BINDING, DEFAULT_REQUIRE_DEVICE_BINDING),
                getBooleanAttribute(client, REQUIRE_TOTP, DEFAULT_REQUIRE_TOTP),
                transactionTtl,
                interactionCodeTtl
        );
    }

    static boolean getBooleanAttribute(ClientModel client, String key, boolean defaultValue) {
        String value = client.getAttribute(key);
        return value == null || value.isBlank() ? defaultValue : Boolean.parseBoolean(value);
    }

    static long getPositiveLongAttribute(ClientModel client, String key, long defaultValue) {
        String value = client.getAttribute(key);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }

        try {
            long parsed = Long.parseLong(value);
            return parsed > 0 ? parsed : defaultValue;
        } catch (NumberFormatException ignored) {
            return defaultValue;
        }
    }
}
