package io.github.haririalii.keycloak.interaction.authentication;

import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.services.managers.BruteForceProtector;

import java.util.Set;

public class PasswordAuthenticationService {
    private static final Set<String> AUTHENTICATION_CATEGORY = Set.of(PasswordCredentialModel.TYPE);

    private final KeycloakSession session;

    public PasswordAuthenticationService(KeycloakSession session) {
        this.session = session;
    }

    public boolean authenticate(RealmModel realm, UserModel user, String password) {
        BruteForceProtector bruteForceProtector = session.getProvider(BruteForceProtector.class);
        if (bruteForceProtector.isTemporarilyDisabled(session, realm, user)
                || bruteForceProtector.isPermanentlyLockedOut(session, realm, user)) {
            return false;
        }

        boolean valid = user.credentialManager().isValid(UserCredentialModel.password(password));
        if (valid) {
            bruteForceProtector.successfulLogin(
                    realm,
                    user,
                    session.getContext().getConnection(),
                    session.getContext().getUri(),
                    AUTHENTICATION_CATEGORY
            );
        } else {
            bruteForceProtector.failedLogin(
                    realm,
                    user,
                    session.getContext().getConnection(),
                    session.getContext().getUri(),
                    AUTHENTICATION_CATEGORY
            );
        }
        return valid;
    }
}
