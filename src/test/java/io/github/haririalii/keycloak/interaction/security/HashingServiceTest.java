package io.github.haririalii.keycloak.interaction.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class HashingServiceTest {

    private final HashingService hashingService = new HashingService();

    @Test
    void hashesDeterministically() {
        assertEquals(hashingService.sha256("abc"), hashingService.sha256("abc"));
        assertNotEquals(hashingService.sha256("abc"), hashingService.sha256("def"));
    }
}
