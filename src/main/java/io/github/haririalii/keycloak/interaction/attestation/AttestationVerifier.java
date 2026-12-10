package io.github.haririalii.keycloak.interaction.attestation;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

public interface AttestationVerifier {

    AttestationResult verify(RealmModel realm, ClientModel client, String devicePublicKey, String attestation);
}
