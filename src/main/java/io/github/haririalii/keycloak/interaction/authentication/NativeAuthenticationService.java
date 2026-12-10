package io.github.haririalii.keycloak.interaction.authentication;

import java.time.Instant;
import java.util.LinkedHashSet;

import io.github.haririalii.keycloak.interaction.attestation.AttestationResult;
import io.github.haririalii.keycloak.interaction.attestation.AttestationVerifier;
import io.github.haririalii.keycloak.interaction.dto.AuthenticationResponse;
import io.github.haririalii.keycloak.interaction.dto.IdentifyRequest;
import io.github.haririalii.keycloak.interaction.dto.InteractionCodeResponse;
import io.github.haririalii.keycloak.interaction.dto.NextStep;
import io.github.haririalii.keycloak.interaction.dto.PasswordRequest;
import io.github.haririalii.keycloak.interaction.dto.StartInteractionRequest;
import io.github.haririalii.keycloak.interaction.dto.StartInteractionResponse;
import io.github.haririalii.keycloak.interaction.event.NativeAuthenticationEvent;
import io.github.haririalii.keycloak.interaction.interaction.InteractionCodeService;
import io.github.haririalii.keycloak.interaction.persistence.NativeAuthenticationTransactionEntity;
import io.github.haririalii.keycloak.interaction.security.HashingService;
import io.github.haririalii.keycloak.interaction.security.PkceValidator;
import io.github.haririalii.keycloak.interaction.security.SecureTokenGenerator;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationStatus;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationStep;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationTransactionRepository;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;

public class NativeAuthenticationService {

    private final KeycloakSession session;
    private final AuthenticationTransactionRepository transactionRepository;
    private final InteractionCodeService interactionCodeService;
    private final PasswordAuthenticationService passwordAuthenticationService;
    private final AttestationVerifier attestationVerifier;
    private final PkceValidator pkceValidator;
    private final SecureTokenGenerator tokenGenerator;
    private final HashingService hashingService;

    public NativeAuthenticationService(
            KeycloakSession session,
            AuthenticationTransactionRepository transactionRepository,
            InteractionCodeService interactionCodeService,
            PasswordAuthenticationService passwordAuthenticationService,
            AttestationVerifier attestationVerifier,
            PkceValidator pkceValidator,
            SecureTokenGenerator tokenGenerator,
            HashingService hashingService
    ) {
        this.session = session;
        this.transactionRepository = transactionRepository;
        this.interactionCodeService = interactionCodeService;
        this.passwordAuthenticationService = passwordAuthenticationService;
        this.attestationVerifier = attestationVerifier;
        this.pkceValidator = pkceValidator;
        this.tokenGenerator = tokenGenerator;
        this.hashingService = hashingService;
    }

    public StartInteractionResponse start(RealmModel realm, StartInteractionRequest request) {
        ClientModel client = requireClient(realm, request.getClientId());
        NativeClientConfig config = requireEnabledClient(client);
        pkceValidator.validateChallenge(request.getCodeChallenge(), request.getCodeChallengeMethod());

        AttestationResult attestation = attestationVerifier.verify(
                realm,
                client,
                request.getDevicePublicKey(),
                request.getAttestation()
        );
        if (config.requireAttestation() && !attestation.valid()) {
            audit(NativeAuthenticationEvent.ATTESTATION_FAILED, client, null, "attestation", "rejected");
            throw badRequest("INVALID_REQUEST");
        }

        String rawHandle = tokenGenerator.generateUrlSafeToken();
        Instant now = Instant.now();
        NativeAuthenticationTransactionEntity entity = new NativeAuthenticationTransactionEntity();
        entity.setId(KeycloakModelUtils.generateId());
        entity.setRealmId(realm.getId());
        entity.setClientId(client.getClientId());
        entity.setStatus(AuthenticationStatus.CREATED.name());
        entity.setCurrentStep(AuthenticationStep.USER_IDENTIFIER.name());
        entity.setCodeChallenge(request.getCodeChallenge());
        entity.setCodeChallengeMethod(request.getCodeChallengeMethod());
        entity.setDeviceKeyThumbprint(deviceThumbprint(request.getDevicePublicKey(), config.requireDeviceBinding()));
        entity.setAttestationStatus(attestation.deviceIntegrity());
        entity.setAuthenticationMethods("");
        entity.setCreatedAt(now);
        entity.setExpiresAt(now.plusSeconds(config.transactionTtlSeconds()));
        entity.setFailedAttempts(0);
        entity.setHandleHash(hashingService.sha256(rawHandle));
        transactionRepository.save(entity);

        audit(NativeAuthenticationEvent.NATIVE_INTERACTION_STARTED, client, null, "transactionId", entity.getId());
        return new StartInteractionResponse(rawHandle, config.transactionTtlSeconds(), new NextStep(AuthenticationStep.USER_IDENTIFIER.name()));
    }

    public AuthenticationResponse identify(RealmModel realm, String interactionHandle, IdentifyRequest request) {
        NativeAuthenticationTransactionEntity entity = requireActiveTransaction(realm, interactionHandle);
        if (AuthenticationStep.USER_IDENTIFIER != AuthenticationStep.valueOf(entity.getCurrentStep())) {
            throw badRequest("INVALID_REQUEST");
        }

        ClientModel client = requireClient(realm, entity.getClientId());
        requireEnabledClient(client);
        UserModel user = KeycloakModelUtils.findUserByNameOrEmail(session, realm, request.getUsername());

        entity.setStatus(AuthenticationStatus.IDENTIFIED.name());
        entity.setCurrentStep(AuthenticationStep.PASSWORD.name());
        entity.setUserId(user != null ? user.getId() : null);
        transactionRepository.update(entity);

        audit(NativeAuthenticationEvent.NATIVE_USER_IDENTIFIED, client, user, "transactionId", entity.getId());
        return new AuthenticationResponse(new NextStep(AuthenticationStep.PASSWORD.name()));
    }

    public InteractionCodeResponse password(RealmModel realm, String interactionHandle, PasswordRequest request) {
        NativeAuthenticationTransactionEntity entity = requireActiveTransaction(realm, interactionHandle);
        if (AuthenticationStep.PASSWORD != AuthenticationStep.valueOf(entity.getCurrentStep())) {
            throw badRequest("INVALID_REQUEST");
        }

        ClientModel client = requireClient(realm, entity.getClientId());
        NativeClientConfig config = requireEnabledClient(client);
        UserModel user = entity.getUserId() == null ? null : session.users().getUserById(realm, entity.getUserId());
        boolean valid = user != null && user.isEnabled() && passwordAuthenticationService.authenticate(realm, user, request.getPassword());
        if (!valid) {
            entity.setFailedAttempts(entity.getFailedAttempts() + 1);
            entity.setStatus(AuthenticationStatus.AUTHENTICATION_REQUIRED.name());
            transactionRepository.update(entity);
            audit(NativeAuthenticationEvent.NATIVE_AUTHENTICATION_FAILURE, client, user, "transactionId", entity.getId());
            throw unauthorized("INVALID_CREDENTIALS");
        }

        Instant now = Instant.now();
        LinkedHashSet<String> methods = new LinkedHashSet<>();
        methods.add("pwd");
        entity.setStatus(AuthenticationStatus.AUTHENTICATED.name());
        entity.setAuthenticationMethods(transactionRepository.fromSet(methods));
        entity.setAuthenticatedAt(now);
        transactionRepository.update(entity);

        InteractionCodeResponse response = interactionCodeService.issue(
                realm,
                client,
                user,
                entity,
                methods,
                now,
                config.interactionCodeTtlSeconds()
        );
        entity.setStatus(AuthenticationStatus.COMPLETED.name());
        entity.setCurrentStep(AuthenticationStep.COMPLETE.name());
        transactionRepository.update(entity);
        audit(NativeAuthenticationEvent.NATIVE_AUTHENTICATION_SUCCESS, client, user, "transactionId", entity.getId());
        return response;
    }

    private NativeAuthenticationTransactionEntity requireActiveTransaction(RealmModel realm, String interactionHandle) {
        NativeAuthenticationTransactionEntity entity = transactionRepository.findByHandleHash(hashingService.sha256(interactionHandle))
                .orElseThrow(() -> badRequest("INVALID_REQUEST"));
        if (!realm.getId().equals(entity.getRealmId())) {
            throw badRequest("INVALID_REQUEST");
        }
        if (entity.getExpiresAt().isBefore(Instant.now())) {
            entity.setStatus(AuthenticationStatus.EXPIRED.name());
            transactionRepository.update(entity);
            throw badRequest("INTERACTION_EXPIRED");
        }
        return entity;
    }

    private ClientModel requireClient(RealmModel realm, String clientId) {
        ClientModel client = realm.getClientByClientId(clientId);
        if (client == null || !client.isEnabled()) {
            throw badRequest("INVALID_REQUEST");
        }
        return client;
    }

    private NativeClientConfig requireEnabledClient(ClientModel client) {
        NativeClientConfig config = NativeClientConfig.from(client);
        if (!config.enabled()) {
            throw badRequest("INVALID_REQUEST");
        }
        return config;
    }

    private String deviceThumbprint(String devicePublicKey, boolean required) {
        if (devicePublicKey == null || devicePublicKey.isBlank()) {
            if (required) {
                throw badRequest("INVALID_REQUEST");
            }
            return null;
        }
        return hashingService.sha256(devicePublicKey);
    }

    private void audit(String action, ClientModel client, UserModel user, String detailKey, String detailValue) {
        EventBuilder event = new EventBuilder(session.getContext().getRealm(), session, session.getContext().getConnection())
                .event(EventType.LOGIN)
                .client(client);
        event.detail("native_interaction.event", action)
                .detail("native_interaction.category", NativeAuthenticationEvent.CATEGORY)
                .detail("client_id", client.getClientId());
        if (detailKey != null && detailValue != null) {
            event.detail(detailKey, detailValue);
        }
        if (user != null) {
            event.user(user);
        }
        event.success();
    }

    private WebApplicationException badRequest(String error) {
        return errorResponse(Response.Status.BAD_REQUEST, error);
    }

    private WebApplicationException unauthorized(String error) {
        return errorResponse(Response.Status.UNAUTHORIZED, error);
    }

    public static WebApplicationException errorResponse(Response.Status status, String error) {
        return new WebApplicationException(
                Response.status(status)
                        .type(MediaType.APPLICATION_JSON_TYPE)
                        .entity(new io.github.haririalii.keycloak.interaction.dto.ErrorResponse(error))
                        .build()
        );
    }
}
