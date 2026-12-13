package com.mizanwise.keycloak_interaction_spi.transaction;

import com.mizanwise.keycloak_interaction_spi.persistence.NativeAuthenticationTransactionEntity;
import com.mizanwise.keycloak_interaction_spi.persistence.TotpRetryEntity;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;

import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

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
                .setLockMode(LockModeType.PESSIMISTIC_WRITE)
                .getResultList().stream().findFirst();
    }

    public TotpRetryEntity lockTotpAccount(String accountKey) {
        // Precreated rows let concurrent first attempts lock an account before its retry row exists.
        int bucket = Math.floorMod(accountKey.hashCode(), 64);
        Objects.requireNonNull(
                entityManager.find(TotpRetryEntity.class, "bucket-" + bucket, LockModeType.PESSIMISTIC_WRITE),
                "Missing TOTP retry bucket"
        );
        entityManager.createQuery("""
                        delete from TotpRetryEntity r where r.bucket = :bucket and r.expiresAt <= :now
                        """)
                .setParameter("bucket", bucket)
                .setParameter("now", Instant.now())
                .executeUpdate();
        return entityManager.find(TotpRetryEntity.class, accountKey);
    }

    public void recordTotpFailure(String accountKey, TotpRetryEntity retry, Instant expiresAt) {
        if (retry == null) {
            retry = new TotpRetryEntity(accountKey, Math.floorMod(accountKey.hashCode(), 64), expiresAt);
            entityManager.persist(retry);
        }
        retry.recordFailure();
    }

    public void clearTotpFailures(TotpRetryEntity retry) {
        if (retry != null) {
            entityManager.remove(retry);
        }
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
