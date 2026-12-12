package com.mizanwise.keycloak_interaction_spi.attestation;

import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;

public interface AttestationVerifier {

    AttestationResult verify(RealmModel realm, ClientModel client, String devicePublicKey, String attestation);
}
