package io.github.haririalii.keycloak.interaction.security;

import java.security.SecureRandom;
import java.util.Base64;

public class SecureTokenGenerator {

    private final SecureRandom secureRandom = new SecureRandom();

    public String generateUrlSafeToken() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
