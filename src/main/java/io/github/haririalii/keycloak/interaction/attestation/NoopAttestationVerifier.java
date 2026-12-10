package io.github.haririalii.keycloak.interaction.attestation;

import java.time.Instant;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

public final class NoopAttestationVerifier implements AttestationVerifier {

    @Override
    public AttestationResult verify(RealmModel realm, ClientModel client, String devicePublicKey, String attestation) {
        return new AttestationResult(true, "NOOP", client.getClientId(), "UNVERIFIED", Instant.now());
    }
}
