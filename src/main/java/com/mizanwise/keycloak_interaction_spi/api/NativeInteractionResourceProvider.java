package com.mizanwise.keycloak_interaction_spi.api;

import com.mizanwise.keycloak_interaction_spi.attestation.NoopAttestationVerifier;
import com.mizanwise.keycloak_interaction_spi.authentication.NativeAuthenticationService;
import com.mizanwise.keycloak_interaction_spi.authentication.PasswordAuthenticationService;
import com.mizanwise.keycloak_interaction_spi.authentication.step.InteractionStepAction;
import com.mizanwise.keycloak_interaction_spi.authentication.step.PasswordStepAction;
import com.mizanwise.keycloak_interaction_spi.authentication.step.TotpStepAction;
import com.mizanwise.keycloak_interaction_spi.transaction.AuthenticationStep;
import com.mizanwise.keycloak_interaction_spi.authentication.step.UserIdentifierStepAction;
import com.mizanwise.keycloak_interaction_spi.interaction.InteractionCodeRepository;
import com.mizanwise.keycloak_interaction_spi.interaction.InteractionCodeService;
import com.mizanwise.keycloak_interaction_spi.security.HashingService;
import com.mizanwise.keycloak_interaction_spi.security.PkceValidator;
import com.mizanwise.keycloak_interaction_spi.security.SecureTokenGenerator;
import com.mizanwise.keycloak_interaction_spi.transaction.AuthenticationTransactionRepository;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

import java.util.List;

public class NativeInteractionResourceProvider implements RealmResourceProvider {

    private final KeycloakSession session;

    public NativeInteractionResourceProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public Object getResource() {
        HashingService hashingService = new HashingService();
        SecureTokenGenerator secureTokenGenerator = new SecureTokenGenerator();
        PkceValidator pkceValidator = new PkceValidator();
        var entityManager = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        AuthenticationTransactionRepository transactionRepository = new AuthenticationTransactionRepository(entityManager);
        InteractionCodeRepository interactionCodeRepository = new InteractionCodeRepository(entityManager);
        InteractionCodeService interactionCodeService = new InteractionCodeService(
                session,
                interactionCodeRepository,
                secureTokenGenerator,
                hashingService
        );
        NativeAuthenticationService service = new NativeAuthenticationService(
                session,
                transactionRepository,
                interactionCodeService,
                new PasswordAuthenticationService(session),
                new NoopAttestationVerifier(),
                pkceValidator,
                secureTokenGenerator,
                hashingService
        );
        List<InteractionStepAction> stepActions = List.of(
                new UserIdentifierStepAction(service),
                new PasswordStepAction(service),
                new TotpStepAction(service, AuthenticationStep.OTP),
                new TotpStepAction(service, AuthenticationStep.OTP_ENROLLMENT)
        );
        return new NativeInteractionResource(session, service, stepActions);
    }

    @Override
    public void close() {
    }
}
