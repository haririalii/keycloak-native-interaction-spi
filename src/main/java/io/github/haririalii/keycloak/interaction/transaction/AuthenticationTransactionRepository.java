package io.github.haririalii.keycloak.interaction.transaction;

import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import io.github.haririalii.keycloak.interaction.persistence.NativeAuthenticationTransactionEntity;
import jakarta.persistence.EntityManager;

public class AuthenticationTransactionRepository {

    private final EntityManager entityManager;

    public AuthenticationTransactionRepository(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    public void save(NativeAuthenticationTransactionEntity entity) {
        entityManager.persist(entity);
    }

    public NativeAuthenticationTransactionEntity update(NativeAuthenticationTransactionEntity entity) {
        return entityManager.merge(entity);
    }

    public Optional<NativeAuthenticationTransactionEntity> findByHandleHash(String handleHash) {
        return entityManager.createNamedQuery(
                        "NativeAuthenticationTransactionEntity.findByHandleHash",
                        NativeAuthenticationTransactionEntity.class
                )
                .setParameter("handleHash", handleHash)
                .getResultStream()
                .findFirst();
    }

    public int deleteExpired(Instant cutoff) {
        return entityManager.createNamedQuery("NativeAuthenticationTransactionEntity.deleteExpired")
                .setParameter("cutoff", cutoff)
                .executeUpdate();
    }

    public AuthenticationTransaction toModel(NativeAuthenticationTransactionEntity entity) {
        return new AuthenticationTransaction(
                entity.getId(),
                entity.getRealmId(),
                entity.getClientId(),
                entity.getUserId(),
                AuthenticationStatus.valueOf(entity.getStatus()),
                AuthenticationStep.valueOf(entity.getCurrentStep()),
                entity.getCodeChallenge(),
                entity.getCodeChallengeMethod(),
                entity.getDeviceKeyThumbprint(),
                entity.getAttestationStatus(),
                toSet(entity.getAuthenticationMethods()),
                entity.getCreatedAt(),
                entity.getExpiresAt(),
                entity.getAuthenticatedAt(),
                entity.getFailedAttempts()
        );
    }

    public String fromSet(Set<String> values) {
        return String.join(",", values);
    }

    private Set<String> toSet(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        return new LinkedHashSet<>(Arrays.asList(raw.split(",")));
    }
}
