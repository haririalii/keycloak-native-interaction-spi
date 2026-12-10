package io.github.haririalii.keycloak.interaction.interaction;

import java.time.Instant;
import java.util.Set;

import io.github.haririalii.keycloak.interaction.dto.InteractionCodeResponse;
import io.github.haririalii.keycloak.interaction.event.NativeAuthenticationEvent;
import io.github.haririalii.keycloak.interaction.persistence.InteractionCodeEntity;
import io.github.haririalii.keycloak.interaction.persistence.NativeAuthenticationTransactionEntity;
import io.github.haririalii.keycloak.interaction.security.HashingService;
import io.github.haririalii.keycloak.interaction.security.SecureTokenGenerator;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.Response;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;

public class InteractionCodeService {

    private final KeycloakSession session;
    private final InteractionCodeRepository repository;
    private final SecureTokenGenerator tokenGenerator;
    private final HashingService hashingService;

    public InteractionCodeService(
            KeycloakSession session,
            InteractionCodeRepository repository,
            SecureTokenGenerator tokenGenerator,
            HashingService hashingService
    ) {
        this.session = session;
        this.repository = repository;
        this.tokenGenerator = tokenGenerator;
        this.hashingService = hashingService;
    }

    public InteractionCodeResponse issue(
            RealmModel realm,
            ClientModel client,
            UserModel user,
            NativeAuthenticationTransactionEntity transaction,
            Set<String> authenticationMethods,
            Instant now,
            long interactionCodeTtlSeconds
    ) {
        String rawCode = tokenGenerator.generateUrlSafeToken();
        InteractionCodeEntity entity = new InteractionCodeEntity();
        entity.setId(KeycloakModelUtils.generateId());
        entity.setTransactionId(transaction.getId());
        entity.setRealmId(realm.getId());
        entity.setClientId(client.getClientId());
        entity.setUserId(user.getId());
        entity.setCodeChallenge(transaction.getCodeChallenge());
        entity.setCodeChallengeMethod(transaction.getCodeChallengeMethod());
        entity.setDeviceKeyThumbprint(transaction.getDeviceKeyThumbprint());
        entity.setAuthenticationMethods(repository.fromSet(authenticationMethods));
        entity.setAuthenticatedAt(transaction.getAuthenticatedAt());
        entity.setIssuedAt(now);
        entity.setExpiresAt(now.plusSeconds(interactionCodeTtlSeconds));
        entity.setCodeHash(hashingService.sha256(rawCode));
        repository.save(entity);
        audit(NativeAuthenticationEvent.INTERACTION_CODE_ISSUED, client, user, entity.getId());
        return new InteractionCodeResponse(rawCode, interactionCodeTtlSeconds);
    }

    public InteractionCodeEntity requireConsumable(RealmModel realm, ClientModel client, String rawInteractionCode) {
        InteractionCodeEntity existing = repository.findByCodeHash(hashingService.sha256(rawInteractionCode))
                .orElseThrow(() -> oauthException(Response.Status.BAD_REQUEST));
        if (!realm.getId().equals(existing.getRealmId()) || !client.getClientId().equals(existing.getClientId())) {
            throw oauthException(Response.Status.BAD_REQUEST);
        }
        if (existing.getExpiresAt().isBefore(Instant.now())) {
            throw oauthException(Response.Status.BAD_REQUEST);
        }
        return existing;
    }

    public InteractionCodeEntity consume(InteractionCodeEntity code, ClientModel client, UserModel user) {
        InteractionCodeEntity consumed = repository.consume(code.getId(), Instant.now())
                .orElseThrow(() -> oauthException(Response.Status.BAD_REQUEST));
        audit(NativeAuthenticationEvent.INTERACTION_CODE_REDEEMED, client, user, consumed.getId());
        return consumed;
    }

    private void audit(String action, ClientModel client, UserModel user, String codeId) {
        EventBuilder event = new EventBuilder(session.getContext().getRealm(), session, session.getContext().getConnection())
                .event(EventType.LOGIN)
                .client(client);
        event.detail("native_interaction.event", action)
                .detail("native_interaction.category", NativeAuthenticationEvent.CATEGORY)
                .detail("client_id", client.getClientId())
                .detail("interaction_code_id", codeId);
        if (user != null) {
            event.user(user);
        }
        event.success();
    }

    private WebApplicationException oauthException(Response.Status status) {
        return new WebApplicationException(status);
    }
}
