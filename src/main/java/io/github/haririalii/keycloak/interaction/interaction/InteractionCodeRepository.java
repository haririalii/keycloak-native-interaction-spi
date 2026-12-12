package io.github.haririalii.keycloak.interaction.interaction;

import io.github.haririalii.keycloak.interaction.persistence.InteractionCodeEntity;
import jakarta.persistence.EntityManager;
import jakarta.transaction.Transactional;

import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

public class InteractionCodeRepository {

    private final EntityManager entityManager;

    public InteractionCodeRepository(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    public void save(InteractionCodeEntity entity) {
        entityManager.persist(entity);
    }

    public Optional<InteractionCodeEntity> findByCodeHash(String codeHash) {
        return entityManager.createNamedQuery("InteractionCodeEntity.findByCodeHash", InteractionCodeEntity.class)
                .setParameter("codeHash", codeHash)
                .getResultStream()
                .findFirst();
    }

    @Transactional
    public Optional<InteractionCodeEntity> consume(String id, Instant now) {
        int updated = entityManager.createQuery(
                        "update InteractionCodeEntity c set c.consumedAt = :now " +
                                "where c.id = :id and c.consumedAt is null and c.expiresAt > :now"
                )
                .setParameter("now", now)
                .setParameter("id", id)
                .executeUpdate();
        if (updated != 1) {
            return Optional.empty();
        }
        entityManager.clear();
        return Optional.ofNullable(entityManager.find(InteractionCodeEntity.class, id));
    }

    public int deleteExpired(Instant cutoff) {
        return entityManager.createNamedQuery("InteractionCodeEntity.deleteExpired")
                .setParameter("cutoff", cutoff)
                .executeUpdate();
    }

    public InteractionCode toModel(InteractionCodeEntity entity) {
        return new InteractionCode(
                entity.getId(),
                entity.getTransactionId(),
                entity.getRealmId(),
                entity.getClientId(),
                entity.getUserId(),
                entity.getCodeChallenge(),
                entity.getCodeChallengeMethod(),
                entity.getDeviceKeyThumbprint(),
                toSet(entity.getAuthenticationMethods()),
                entity.getAuthenticatedAt(),
                entity.getIssuedAt(),
                entity.getExpiresAt(),
                entity.getConsumedAt()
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
