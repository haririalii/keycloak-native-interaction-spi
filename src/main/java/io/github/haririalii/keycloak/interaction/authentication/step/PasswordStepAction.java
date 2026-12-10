package io.github.haririalii.keycloak.interaction.authentication.step;

import java.io.IOException;

import io.github.haririalii.keycloak.interaction.authentication.NativeAuthenticationService;
import io.github.haririalii.keycloak.interaction.dto.PasswordRequest;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationStep;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.RealmModel;
import org.keycloak.util.JsonSerialization;

public class PasswordStepAction implements InteractionStepAction {

    private final NativeAuthenticationService service;

    public PasswordStepAction(NativeAuthenticationService service) {
        this.service = service;
    }

    @Override
    public AuthenticationStep getStep() {
        return AuthenticationStep.PASSWORD;
    }

    @Override
    public Object doAction(RealmModel realm, String interactionHandle, String requestBody) {
        return service.password(realm, interactionHandle, readRequest(requestBody));
    }

    private PasswordRequest readRequest(String requestBody) {
        try {
            return JsonSerialization.readValue(requestBody, PasswordRequest.class);
        } catch (IOException e) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
    }
}
