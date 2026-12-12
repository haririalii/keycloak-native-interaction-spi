package com.mizanwise.keycloak_interaction_spi.attestation;

import java.time.Instant;

public record AttestationResult(
        boolean valid,
        String platform,
        String applicationId,
        String deviceIntegrity,
        Instant verifiedAt
) {
}
