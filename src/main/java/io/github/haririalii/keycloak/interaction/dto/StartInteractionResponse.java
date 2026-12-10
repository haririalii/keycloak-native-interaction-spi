package io.github.haririalii.keycloak.interaction.dto;

public class StartInteractionResponse {

    private String interactionHandle;
    private long expiresIn;
    private NextStep next;

    public StartInteractionResponse() {
    }

    public StartInteractionResponse(String interactionHandle, long expiresIn, NextStep next) {
        this.interactionHandle = interactionHandle;
        this.expiresIn = expiresIn;
        this.next = next;
    }

    public String getInteractionHandle() {
        return interactionHandle;
    }

    public void setInteractionHandle(String interactionHandle) {
        this.interactionHandle = interactionHandle;
    }

    public long getExpiresIn() {
        return expiresIn;
    }

    public void setExpiresIn(long expiresIn) {
        this.expiresIn = expiresIn;
    }

    public NextStep getNext() {
        return next;
    }

    public void setNext(NextStep next) {
        this.next = next;
    }
}
