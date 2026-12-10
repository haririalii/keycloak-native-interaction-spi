package io.github.haririalii.keycloak.interaction.transaction;

public enum AuthenticationStatus {
    CREATED,
    IDENTIFIED,
    AUTHENTICATION_REQUIRED,
    AUTHENTICATED,
    COMPLETED,
    FAILED,
    EXPIRED
}
