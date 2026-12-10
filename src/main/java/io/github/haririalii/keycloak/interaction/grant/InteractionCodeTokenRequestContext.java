package io.github.haririalii.keycloak.interaction.grant;

import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.OAuth2Constants;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.context.ClientModelContext;
import org.keycloak.services.clientpolicy.context.ScopeParameterContext;

final class InteractionCodeTokenRequestContext implements ClientModelContext, ScopeParameterContext {

    private final KeycloakSession session;
    private final MultivaluedMap<String, String> params;

    InteractionCodeTokenRequestContext(KeycloakSession session, MultivaluedMap<String, String> params) {
        this.session = session;
        this.params = params;
    }

    @Override
    public ClientPolicyEvent getEvent() {
        return ClientPolicyEvent.TOKEN_REQUEST;
    }

    @Override
    public ClientModel getClient() {
        return session.getContext().getClient();
    }

    @Override
    public String getScopeParameter() {
        return params.getFirst(OAuth2Constants.SCOPE);
    }

    public MultivaluedMap<String, String> getParams() {
        return params;
    }
}
