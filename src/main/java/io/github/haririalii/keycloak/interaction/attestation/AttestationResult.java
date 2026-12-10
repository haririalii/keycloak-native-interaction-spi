package io.github.haririalii.keycloak.interaction.attestation;

import java.time.Instant;

public record AttestationResult(
        boolean valid,
        String platform,
        String applicationId,
        String deviceIntegrity,
        Instant verifiedAt
) {
}
