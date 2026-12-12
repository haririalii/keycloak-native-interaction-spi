package com.mizanwise.keycloak_interaction_spi.transaction;

public enum AuthenticationStatus {
    CREATED,
    IDENTIFIED,
    AUTHENTICATION_REQUIRED,
    AUTHENTICATED,
    COMPLETED,
    FAILED,
    EXPIRED
}
