package com.mizanwise.keycloak_interaction_spi.dto;

import com.mizanwise.keycloak_interaction_spi.transaction.AuthenticationStep;

public class TotpEnrollmentStep extends NextStep {
    private final String setupKey;
    private final String algorithm;
    private final int digits;
    private final int period;

    public TotpEnrollmentStep(String setupKey, String algorithm, int digits, int period) {
        super(AuthenticationStep.OTP_ENROLLMENT.name());
        this.setupKey = setupKey;
        this.algorithm = algorithm;
        this.digits = digits;
        this.period = period;
    }

    public String getSetupKey() {
        return setupKey;
    }

    public String getAlgorithm() {
        return algorithm;
    }

    public int getDigits() {
        return digits;
    }

    public int getPeriod() {
        return period;
    }
}
