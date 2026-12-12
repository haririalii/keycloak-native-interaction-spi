package com.mizanwise.keycloak_interaction_spi.grant;

import com.mizanwise.keycloak_interaction_spi.authentication.NativeClientConfig;
import com.mizanwise.keycloak_interaction_spi.event.NativeAuthenticationEvent;
import com.mizanwise.keycloak_interaction_spi.interaction.InteractionCodeRepository;
import com.mizanwise.keycloak_interaction_spi.interaction.InteractionCodeService;
import com.mizanwise.keycloak_interaction_spi.persistence.InteractionCodeEntity;
import com.mizanwise.keycloak_interaction_spi.security.HashingService;
import com.mizanwise.keycloak_interaction_spi.security.PkceValidator;
import com.mizanwise.keycloak_interaction_spi.security.SecureTokenGenerator;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.OAuth2Constants;
import org.keycloak.OAuthErrorException;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.models.*;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.grants.OAuth2GrantTypeBase;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.CorsErrorResponseException;
import org.keycloak.services.Urls;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.managers.UserSessionManager;
import org.keycloak.services.util.DefaultClientSessionContext;

import java.util.Set;

public class InteractionCodeGrantType extends OAuth2GrantTypeBase {

    public static final String GRANT_TYPE = "urn:bank:params:oauth:grant-type:interaction-code";

    @Override
    public Response process(Context context) {
        setContext(context);

        rejectAuthenticationParameters();

        String interactionCode = formParams.getFirst("interaction_code");
        String codeVerifier = formParams.getFirst(OAuth2Constants.CODE_VERIFIER);
        if (interactionCode == null || codeVerifier == null) {
            throw error(OAuthErrorException.INVALID_REQUEST, "Missing interaction_code or code_verifier", Response.Status.BAD_REQUEST);
        }

        NativeClientConfig config = NativeClientConfig.from(client);
        if (!config.enabled()) {
            event.error(Errors.NOT_ALLOWED);
            throw error(OAuthErrorException.UNAUTHORIZED_CLIENT, "Client not allowed to use native interaction flow", Response.Status.BAD_REQUEST);
        }

        try {
            session.clientPolicy().triggerOnEvent(new InteractionCodeTokenRequestContext(session, formParams));
        } catch (ClientPolicyException cpe) {
            event.detail(Details.REASON, Details.CLIENT_POLICY_ERROR);
            event.detail(Details.CLIENT_POLICY_ERROR, cpe.getError());
            event.detail(Details.CLIENT_POLICY_ERROR_DETAIL, cpe.getErrorDetail());
            event.error(cpe.getError());
            throw error(cpe.getError(), cpe.getErrorDetail(), cpe.getErrorStatus());
        }

        InteractionCodeService codeService = new InteractionCodeService(
                session,
                new InteractionCodeRepository(session.getProvider(org.keycloak.connections.jpa.JpaConnectionProvider.class).getEntityManager()),
                new SecureTokenGenerator(),
                new HashingService()
        );
        InteractionCodeEntity stored = codeService.requireConsumable(realm, client, interactionCode);

        PkceValidator pkceValidator = new PkceValidator();
        if (!pkceValidator.matches(stored.getCodeChallenge(), stored.getCodeChallengeMethod(), codeVerifier)) {
            event.detail("native_interaction.event", NativeAuthenticationEvent.PKCE_VALIDATION_FAILED);
            event.error(Errors.INVALID_CODE_VERIFIER);
            throw error(OAuthErrorException.INVALID_GRANT, "Invalid interaction_code", Response.Status.BAD_REQUEST);
        }

        UserModel user = session.users().getUserById(realm, stored.getUserId());
        if (user == null || !user.isEnabled()) {
            event.error(Errors.USER_NOT_FOUND);
            throw error(OAuthErrorException.INVALID_GRANT, "Invalid interaction_code", Response.Status.BAD_REQUEST);
        }

        InteractionCodeEntity consumed = codeService.consume(stored, client, user);
        if (consumed.getConsumedAt() == null) {
            event.detail("native_interaction.event", NativeAuthenticationEvent.INTERACTION_CODE_REPLAY);
            event.error(Errors.INVALID_CODE);
            throw error(OAuthErrorException.INVALID_GRANT, "Invalid interaction_code", Response.Status.BAD_REQUEST);
        }

        String scope = getRequestedScopes();
        UserSessionModel userSession = new UserSessionManager(session).createUserSession(
                realm,
                user,
                user.getUsername(),
                clientConnection.getRemoteHost(),
                "native-interaction",
                false,
                null,
                null
        );
        userSession.setNote("native_interaction.transaction_id", consumed.getTransactionId());
        userSession.setNote("native_interaction.auth_methods", consumed.getAuthenticationMethods());
        if (consumed.getDeviceKeyThumbprint() != null) {
            userSession.setNote("native_interaction.device_key_thumbprint", consumed.getDeviceKeyThumbprint());
        }
        updateUserSessionFromClientAuth(userSession);

        AuthenticatedClientSessionModel clientSession = session.sessions().createClientSession(realm, client, userSession);
        clientSession.setProtocol(OIDCLoginProtocol.LOGIN_PROTOCOL);
        clientSession.setNote(OIDCLoginProtocol.ISSUER, Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName()));
        clientSession.setNote(OAuth2Constants.SCOPE, scope);
        clientSession.setNote(Constants.GRANT_TYPE, GRANT_TYPE);
        clientSession.setTimestamp(userSession.getLastSessionRefresh());

        ClientSessionContext clientSessionCtx = DefaultClientSessionContext.fromClientSessionAndScopeParameter(clientSession, scope, session);
        clientSessionCtx.setAttribute(Constants.GRANT_TYPE, GRANT_TYPE);

        event.detail(Details.AUTH_METHOD, "native_interaction");
        event.detail("native_interaction.event", NativeAuthenticationEvent.INTERACTION_CODE_REDEEMED);
        event.user(user);

        return createTokenResponse(
                user,
                userSession,
                clientSessionCtx,
                scope,
                false,
                responseBuilder -> new InteractionCodeTokenResponseContext(formParams, clientSessionCtx, responseBuilder)
        );
    }

    @Override
    public boolean isTokenAllowed(KeycloakSession session, AccessToken token) {
        return super.isTokenAllowed(session, token);
    }

    @Override
    public EventType getEventType() {
        return EventType.LOGIN;
    }

    @Override
    public Set<String> getSupportedMultivaluedRequestParameters() {
        return super.getSupportedMultivaluedRequestParameters();
    }

    @Override
    public Set<String> getTokenParameterNames() {
        return Set.of();
    }

    @Override
    public void preProcess(KeycloakSession session, MultivaluedMap<String, String> formParams) throws ClientPolicyException {
        super.preProcess(session, formParams);
    }

    private void rejectAuthenticationParameters() {
        for (String forbidden : new String[]{"username", "password", "otp"}) {
            if (formParams.getFirst(forbidden) != null) {
                event.detail(Details.REASON, "Forbidden parameter: " + forbidden);
                event.error(Errors.INVALID_REQUEST);
                throw error(OAuthErrorException.INVALID_REQUEST, "Forbidden parameter", Response.Status.BAD_REQUEST);
            }
        }
    }

    private CorsErrorResponseException error(String oauthError, String message, Response.Status status) {
        return new CorsErrorResponseException(cors, oauthError, message, status);
    }
}
