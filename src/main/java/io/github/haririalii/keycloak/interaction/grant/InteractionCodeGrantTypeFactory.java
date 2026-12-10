package io.github.haririalii.keycloak.interaction.grant;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.grants.OAuth2GrantType;
import org.keycloak.protocol.oidc.grants.OAuth2GrantTypeFactory;

public class InteractionCodeGrantTypeFactory implements OAuth2GrantTypeFactory {

    @Override
    public OAuth2GrantType create(KeycloakSession session) {
        return new InteractionCodeGrantType();
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return InteractionCodeGrantType.GRANT_TYPE;
    }

    @Override
    public String getShortcut() {
        return "icd";
    }
}
