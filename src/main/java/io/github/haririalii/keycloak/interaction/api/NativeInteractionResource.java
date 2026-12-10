package io.github.haririalii.keycloak.interaction.api;

import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import io.github.haririalii.keycloak.interaction.authentication.NativeAuthenticationService;
import io.github.haririalii.keycloak.interaction.authentication.step.InteractionStepAction;
import io.github.haririalii.keycloak.interaction.dto.StartInteractionRequest;
import io.github.haririalii.keycloak.interaction.dto.StartInteractionResponse;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationStep;
import jakarta.enterprise.inject.Vetoed;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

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
    public Object doStep(
            @PathParam("interactionHandle") String interactionHandle,
            @PathParam("step") String step,
            String requestBody
    ) {
        InteractionStepAction action = stepActions.get(parseStep(step));
        if (action == null) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INVALID_REQUEST");
        }
        return action.doAction(realm(), interactionHandle, requestBody);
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
