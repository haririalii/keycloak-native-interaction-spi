package io.github.haririalii.keycloak.interaction.authentication.step;

import io.github.haririalii.keycloak.interaction.authentication.NativeAuthenticationService;
import io.github.haririalii.keycloak.interaction.dto.IdentifyRequest;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationStep;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.RealmModel;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;

public class UserIdentifierStepAction implements InteractionStepAction {

    private final NativeAuthenticationService service;

    public UserIdentifierStepAction(NativeAuthenticationService service) {
        this.service = service;
    }

    @Override
    public AuthenticationStep getStep() {
        return AuthenticationStep.USER_IDENTIFIER;
    }

    @Override
    public Object doAction(RealmModel realm, String interactionHandle, String requestBody) {
        return service.identify(realm, interactionHandle, readRequest(requestBody));
    }

    private IdentifyRequest readRequest(String requestBody) {
        try {
            return JsonSerialization.readValue(requestBody, IdentifyRequest.class);
        } catch (IOException e) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
    }
}
