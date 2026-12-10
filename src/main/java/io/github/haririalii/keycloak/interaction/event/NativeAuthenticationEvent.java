package io.github.haririalii.keycloak.interaction.event;

public final class NativeAuthenticationEvent {

    public static final String CATEGORY = "native_interaction";
    public static final String NATIVE_INTERACTION_STARTED = "NATIVE_INTERACTION_STARTED";
    public static final String NATIVE_USER_IDENTIFIED = "NATIVE_USER_IDENTIFIED";
    public static final String NATIVE_AUTHENTICATION_SUCCESS = "NATIVE_AUTHENTICATION_SUCCESS";
    public static final String NATIVE_AUTHENTICATION_FAILURE = "NATIVE_AUTHENTICATION_FAILURE";
    public static final String INTERACTION_CODE_ISSUED = "INTERACTION_CODE_ISSUED";
    public static final String INTERACTION_CODE_REDEEMED = "INTERACTION_CODE_REDEEMED";
    public static final String INTERACTION_CODE_REPLAY = "INTERACTION_CODE_REPLAY";
    public static final String INTERACTION_EXPIRED = "INTERACTION_EXPIRED";
    public static final String ATTESTATION_FAILED = "ATTESTATION_FAILED";
    public static final String PKCE_VALIDATION_FAILED = "PKCE_VALIDATION_FAILED";

    private NativeAuthenticationEvent() {
    }
}
