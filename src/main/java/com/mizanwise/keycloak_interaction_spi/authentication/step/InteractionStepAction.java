package com.mizanwise.keycloak_interaction_spi.authentication.step;

import com.mizanwise.keycloak_interaction_spi.transaction.AuthenticationStep;
import org.keycloak.models.RealmModel;

public interface InteractionStepAction {

    AuthenticationStep getStep();

    Object doAction(RealmModel realm, String interactionHandle, String requestBody);
}
