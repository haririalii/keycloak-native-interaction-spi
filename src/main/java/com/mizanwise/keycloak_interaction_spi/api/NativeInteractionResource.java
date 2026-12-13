package com.mizanwise.keycloak_interaction_spi.api;

import com.mizanwise.keycloak_interaction_spi.authentication.NativeAuthenticationService;
import com.mizanwise.keycloak_interaction_spi.authentication.step.InteractionStepAction;
import com.mizanwise.keycloak_interaction_spi.dto.StartInteractionRequest;
import com.mizanwise.keycloak_interaction_spi.dto.StartInteractionResponse;
import com.mizanwise.keycloak_interaction_spi.transaction.AuthenticationStep;
import jakarta.enterprise.inject.Vetoed;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@Vetoed
@Path("/")
@Consumes(MediaType.APPLICATION_JSON)
@Produces(MediaType.APPLICATION_JSON)
public class NativeInteractionResource {

    private final KeycloakSession session;
    private final NativeAuthenticationService service;
    private final Map<AuthenticationStep, InteractionStepAction> stepActions;

    public NativeInteractionResource(
            KeycloakSession session,
            NativeAuthenticationService service,
            List<InteractionStepAction> stepActions
    ) {
        this.session = session;
        this.service = service;
        this.stepActions = new EnumMap<>(AuthenticationStep.class);
        stepActions.forEach(action -> this.stepActions.put(action.getStep(), action));
    }

    @POST
    @Path("interactions")
    public StartInteractionResponse start(StartInteractionRequest request) {
        return service.start(realm(), request);
    }

    @POST
    @Path("interactions/{interactionHandle}/steps/{step}")
    public Response doStep(
            @PathParam("interactionHandle") String interactionHandle,
            @PathParam("step") String step,
            String requestBody
    ) {
        InteractionStepAction action = stepActions.get(parseStep(step));
        if (action == null) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
        Object result = action.doAction(realm(), interactionHandle, requestBody);
        Response.ResponseBuilder response = result instanceof Response stepResponse
                ? Response.fromResponse(stepResponse)
                : Response.ok(result);
        return response.header("Cache-Control", "no-store").build();
    }

    private RealmModel realm() {
        return session.getContext().getRealm();
    }

    private AuthenticationStep parseStep(String step) {
        try {
            return AuthenticationStep.valueOf(step.replace('-', '_').toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
    }
}
