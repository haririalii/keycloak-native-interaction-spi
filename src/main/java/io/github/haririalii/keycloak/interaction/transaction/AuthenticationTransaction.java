package io.github.haririalii.keycloak.interaction.transaction;

import java.time.Instant;
import java.util.Set;

public record AuthenticationTransaction(
        String id,
        String realmId,
        String clientId,
        String userId,
        AuthenticationStatus status,
        AuthenticationStep currentStep,
        String codeChallenge,
        String codeChallengeMethod,
        String deviceKeyThumbprint,
        String attestationStatus,
        Set<String> authenticationMethods,
        Instant createdAt,
        Instant expiresAt,
        Instant authenticatedAt,
        int failedAttempts
) {
}
