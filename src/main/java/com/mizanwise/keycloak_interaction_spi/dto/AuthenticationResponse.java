package com.mizanwise.keycloak_interaction_spi.dto;

public class AuthenticationResponse {

    private NextStep next;

    public AuthenticationResponse() {
    }

    public AuthenticationResponse(NextStep next) {
        this.next = next;
    }

    public NextStep getNext() {
        return next;
    }

    public void setNext(NextStep next) {
        this.next = next;
    }
}
