package io.github.haririalii.keycloak.interaction.dto;

public class InteractionCodeResponse {

    private String interactionCode;
    private long expiresIn;

    public InteractionCodeResponse() {
    }

    public InteractionCodeResponse(String interactionCode, long expiresIn) {
        this.interactionCode = interactionCode;
        this.expiresIn = expiresIn;
    }

    public String getInteractionCode() {
        return interactionCode;
    }

    public void setInteractionCode(String interactionCode) {
        this.interactionCode = interactionCode;
    }

    public long getExpiresIn() {
        return expiresIn;
    }

    public void setExpiresIn(long expiresIn) {
        this.expiresIn = expiresIn;
    }
}
