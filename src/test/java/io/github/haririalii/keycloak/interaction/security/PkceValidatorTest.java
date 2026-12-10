package io.github.haririalii.keycloak.interaction.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PkceValidatorTest {

    private final PkceValidator validator = new PkceValidator();

    @Test
    void computesExpectedChallenge() {
        String verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~ab";
        assertEquals(validator.computeChallenge(verifier), validator.computeChallenge(verifier));
    }

    @Test
    void rejectsPlainMethod() {
        assertThrows(IllegalArgumentException.class, () -> validator.validateChallenge("abc", "plain"));
    }

    @Test
    void matchesValidVerifier() {
        String verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~ab";
        String challenge = validator.computeChallenge(verifier);
        assertTrue(validator.matches(challenge, PkceValidator.METHOD_S256, verifier));
        assertFalse(validator.matches(challenge, PkceValidator.METHOD_S256, verifier + "x"));
    }
}
