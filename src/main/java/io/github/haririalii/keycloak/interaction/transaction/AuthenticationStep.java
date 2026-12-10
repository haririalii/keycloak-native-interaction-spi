package io.github.haririalii.keycloak.interaction.transaction;

public enum AuthenticationStep {
    USER_IDENTIFIER,
    PASSWORD,
    OTP,
    PASSKEY,
    RECOVERY,
    STEP_UP,
    COMPLETE
}
