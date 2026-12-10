package io.github.haririalii.keycloak.interaction.grant;

import jakarta.ws.rs.core.MultivaluedMap;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.protocol.oidc.TokenManager;
import org.keycloak.services.clientpolicy.ClientPolicyEvent;
import org.keycloak.services.clientpolicy.context.ClientPolicyClientSessionContext;

final class InteractionCodeTokenResponseContext implements ClientPolicyClientSessionContext {

    private final MultivaluedMap<String, String> params;
    private final ClientSessionContext clientSessionCtx;
    private final TokenManager.AccessTokenResponseBuilder accessTokenResponseBuilder;

    InteractionCodeTokenResponseContext(
            MultivaluedMap<String, String> params,
            ClientSessionContext clientSessionCtx,
            TokenManager.AccessTokenResponseBuilder accessTokenResponseBuilder) {
        this.params = params;
        this.clientSessionCtx = clientSessionCtx;
        this.accessTokenResponseBuilder = accessTokenResponseBuilder;
    }

    @Override
    public ClientPolicyEvent getEvent() {
        return ClientPolicyEvent.TOKEN_RESPONSE;
    }

    public MultivaluedMap<String, String> getParams() {
        return params;
    }

    @Override
    public org.keycloak.models.AuthenticatedClientSessionModel getClientSession() {
        return clientSessionCtx.getClientSession();
    }

    public ClientSessionContext getClientSessionContext() {
        return clientSessionCtx;
    }

    public TokenManager.AccessTokenResponseBuilder getAccessTokenResponseBuilder() {
        return accessTokenResponseBuilder;
    }
}
