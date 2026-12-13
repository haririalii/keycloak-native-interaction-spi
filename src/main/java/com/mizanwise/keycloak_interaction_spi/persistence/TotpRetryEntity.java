package com.mizanwise.keycloak_interaction_spi.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "kc_native_totp_retry")
public class TotpRetryEntity {
    @Id
    @Column(name = "id", length = 64)
    private String id;

    @Column(name = "bucket", nullable = false)
    private int bucket;

    @Column(name = "failures", nullable = false)
    private int failures;

    @Column(name = "expires_at")
    private Instant expiresAt;

    protected TotpRetryEntity() {
    }

    public TotpRetryEntity(String id, int bucket, Instant expiresAt) {
        this.id = id;
        this.bucket = bucket;
        this.expiresAt = expiresAt;
    }

    public int getFailures() {
        return failures;
    }

    public void recordFailure() {
        failures++;
    }
}
