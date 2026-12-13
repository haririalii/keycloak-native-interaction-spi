package com.mizanwise.keycloak_interaction_spi.authentication.step;

import com.mizanwise.keycloak_interaction_spi.authentication.NativeAuthenticationService;
import com.mizanwise.keycloak_interaction_spi.dto.TotpRequest;
import com.mizanwise.keycloak_interaction_spi.transaction.AuthenticationStep;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.RealmModel;
import org.keycloak.util.JsonSerialization;

import java.io.IOException;

public class TotpStepAction implements InteractionStepAction {
    private final NativeAuthenticationService service;
    private final AuthenticationStep step;

    public TotpStepAction(NativeAuthenticationService service, AuthenticationStep step) {
        this.service = service;
        this.step = step;
    }

    @Override
    public AuthenticationStep getStep() {
        return step;
    }

    @Override
    public Object doAction(RealmModel realm, String interactionHandle, String requestBody) {
        TotpRequest request;
        try {
            request = JsonSerialization.readValue(requestBody, TotpRequest.class);
        } catch (IOException e) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
        if (request == null) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
        return service.totp(realm, interactionHandle, step, request.code());
    }
}
