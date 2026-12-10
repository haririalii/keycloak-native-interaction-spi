package io.github.haririalii.keycloak.interaction.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.regex.Pattern;

public class PkceValidator {

    public static final String METHOD_S256 = "S256";

    private static final Pattern CHALLENGE_PATTERN = Pattern.compile("^[A-Za-z0-9\\-._~]{43,128}$");
    private static final Pattern VERIFIER_PATTERN = Pattern.compile("^[A-Za-z0-9\\-._~]{43,128}$");

    public void validateChallenge(String codeChallenge, String method) {
        if (!METHOD_S256.equals(method)) {
            throw new IllegalArgumentException("Only S256 PKCE is supported");
        }
        if (codeChallenge == null || !CHALLENGE_PATTERN.matcher(codeChallenge).matches()) {
            throw new IllegalArgumentException("Invalid code_challenge");
        }
    }

    public void validateVerifier(String codeVerifier) {
        if (codeVerifier == null || !VERIFIER_PATTERN.matcher(codeVerifier).matches()) {
            throw new IllegalArgumentException("Invalid code_verifier");
        }
    }

    public boolean matches(String storedChallenge, String method, String verifier) {
        validateChallenge(storedChallenge, method);
        validateVerifier(verifier);
        return MessageDigest.isEqual(
                storedChallenge.getBytes(StandardCharsets.US_ASCII),
                computeChallenge(verifier).getBytes(StandardCharsets.US_ASCII)
        );
    }

    public String computeChallenge(String verifier) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(digest.digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
