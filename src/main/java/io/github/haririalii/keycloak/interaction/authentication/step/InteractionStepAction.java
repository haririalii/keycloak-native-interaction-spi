package io.github.haririalii.keycloak.interaction.authentication.step;

import io.github.haririalii.keycloak.interaction.transaction.AuthenticationStep;
import org.keycloak.models.RealmModel;

public interface InteractionStepAction {

    AuthenticationStep getStep();

    Object doAction(RealmModel realm, String interactionHandle, String requestBody);
}
