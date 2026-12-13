package com.mizanwise.keycloak_interaction_spi.authentication;

import com.mizanwise.keycloak_interaction_spi.dto.TotpEnrollmentStep;
import com.mizanwise.keycloak_interaction_spi.persistence.NativeAuthenticationTransactionEntity;
import jakarta.ws.rs.core.Response;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.OTPCredentialProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OTPPolicy;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.models.utils.Base32;
import org.keycloak.models.utils.CredentialValidation;
import org.keycloak.models.utils.HmacOTP;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.stream.Stream;

class TotpAuthenticationService {
    private final KeycloakSession session;

    TotpAuthenticationService(KeycloakSession session) {
        this.session = session;
    }

    boolean isEnrolled(UserModel user) {
        try (Stream<OTPCredentialModel> credentials = credentials(user)) {
            return credentials.findAny().isPresent();
        }
    }

    boolean verify(UserModel user, String code) {
        try (Stream<OTPCredentialModel> credentials = credentials(user)) {
            return credentials.anyMatch(credential -> user.credentialManager().isValid(
                    new UserCredentialModel(credential.getId(), OTPCredentialModel.TYPE, code)
            ));
        }
    }

    TotpEnrollmentStep startEnrollment(RealmModel realm, NativeAuthenticationTransactionEntity interaction) {
        OTPPolicy policy = realm.getOTPPolicy();
        String secret = HmacOTP.generateSecret(20);
        long lifespan = Math.max(1, Duration.between(Instant.now(), interaction.getExpiresAt()).toSeconds() + 1);
        session.singleUseObjects().put(enrollmentKey(interaction), lifespan, Map.of(
                "secret", secret,
                "algorithm", policy.getAlgorithm(),
                "digits", Integer.toString(policy.getDigits()),
                "period", Integer.toString(policy.getPeriod())
        ));
        return new TotpEnrollmentStep(
                Base32.encode(secret.getBytes(StandardCharsets.UTF_8)),
                policy.getAlgorithm().substring("Hmac".length()),
                policy.getDigits(),
                policy.getPeriod()
        );
    }

    boolean confirmEnrollment(RealmModel realm, UserModel user, NativeAuthenticationTransactionEntity interaction, String code) {
        Map<String, String> setup = session.singleUseObjects().get(enrollmentKey(interaction));
        if (setup == null) {
            throw NativeAuthenticationService.errorResponse(Response.Status.BAD_REQUEST, "INTERACTION_EXPIRED");
        }
        OTPCredentialModel credential = OTPCredentialModel.createTOTP(
                setup.get("secret"),
                Integer.parseInt(setup.get("digits")),
                Integer.parseInt(setup.get("period")),
                setup.get("algorithm")
        );
        if (!CredentialValidation.validOTP(code, credential, realm.getOTPPolicy().getLookAheadWindow())) {
            return false;
        }
        OTPCredentialProvider provider = (OTPCredentialProvider) session.getProvider(CredentialProvider.class, "keycloak-otp");
        var stored = provider.createCredential(realm, user, credential);
        if (!realm.getOTPPolicy().isCodeReusable()) {
            // Reserve the confirmation code under the same key used by Keycloak's OTP provider.
            long lifespan = (long) credential.getOTPCredentialData().getPeriod()
                    * (2L * realm.getOTPPolicy().getLookAheadWindow() + 1);
            session.singleUseObjects().putIfAbsent(stored.getId() + "." + code, lifespan);
        }
        user.removeRequiredAction(UserModel.RequiredAction.CONFIGURE_TOTP);
        return true;
    }

    private Stream<OTPCredentialModel> credentials(UserModel user) {
        return user.credentialManager().getStoredCredentialsByTypeStream(OTPCredentialModel.TYPE)
                .map(OTPCredentialModel::createFromCredentialModel)
                .filter(credential -> OTPCredentialModel.TOTP.equals(credential.getOTPCredentialData().getSubType()));
    }

    private String enrollmentKey(NativeAuthenticationTransactionEntity interaction) {
        return "native-interaction-totp-setup:" + interaction.getId();
    }
}
