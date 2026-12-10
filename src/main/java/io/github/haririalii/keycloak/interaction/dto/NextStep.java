package io.github.haririalii.keycloak.interaction.dto;

public class NextStep {

    private String type;

    public NextStep() {
    }

    public NextStep(String type) {
        this.type = type;
    }

    public String getType() {
        return type;
    }

    public void setType(String type) {
        this.type = type;
    }
}
