package com.mizanwise.keycloak_interaction_spi.interaction;

import java.time.Instant;
import java.util.Set;

public record InteractionCode(
        String id,
        String transactionId,
        String realmId,
        String clientId,
        String userId,
        String codeChallenge,
        String codeChallengeMethod,
        String deviceKeyThumbprint,
        Set<String> authenticationMethods,
        Instant authenticatedAt,
        Instant issuedAt,
        Instant expiresAt,
        Instant consumedAt
) {
}
