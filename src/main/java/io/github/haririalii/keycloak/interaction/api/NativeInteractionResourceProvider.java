package io.github.haririalii.keycloak.interaction.api;

import java.util.List;

import io.github.haririalii.keycloak.interaction.attestation.NoopAttestationVerifier;
import io.github.haririalii.keycloak.interaction.authentication.NativeAuthenticationService;
import io.github.haririalii.keycloak.interaction.authentication.PasswordAuthenticationService;
import io.github.haririalii.keycloak.interaction.authentication.step.InteractionStepAction;
import io.github.haririalii.keycloak.interaction.authentication.step.PasswordStepAction;
import io.github.haririalii.keycloak.interaction.authentication.step.UserIdentifierStepAction;
import io.github.haririalii.keycloak.interaction.interaction.InteractionCodeRepository;
import io.github.haririalii.keycloak.interaction.interaction.InteractionCodeService;
import io.github.haririalii.keycloak.interaction.security.HashingService;
import io.github.haririalii.keycloak.interaction.security.PkceValidator;
import io.github.haririalii.keycloak.interaction.security.SecureTokenGenerator;
import io.github.haririalii.keycloak.interaction.transaction.AuthenticationTransactionRepository;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resource.RealmResourceProvider;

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
                new PasswordStepAction(service)
        );
        return new NativeInteractionResource(session, service, stepActions);
    }

    @Override
    public void close() {
    }
}
