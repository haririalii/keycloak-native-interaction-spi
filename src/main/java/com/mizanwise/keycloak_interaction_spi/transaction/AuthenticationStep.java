package com.mizanwise.keycloak_interaction_spi.transaction;

public enum AuthenticationStep {
    USER_IDENTIFIER,
    PASSWORD,
    OTP,
    PASSKEY,
    RECOVERY,
    STEP_UP,
    COMPLETE
}
