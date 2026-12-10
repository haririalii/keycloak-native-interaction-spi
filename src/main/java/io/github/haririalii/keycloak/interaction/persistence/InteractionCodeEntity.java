package io.github.haririalii.keycloak.interaction.persistence;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.NamedQuery;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

@Entity
@Table(name = "kc_interaction_code")
@NamedQuery(
        name = "InteractionCodeEntity.findByCodeHash",
        query = "select c from InteractionCodeEntity c where c.codeHash = :codeHash"
)
@NamedQuery(
        name = "InteractionCodeEntity.deleteExpired",
        query = "delete from InteractionCodeEntity c where c.expiresAt < :cutoff"
)
public class InteractionCodeEntity {

    @Id
    @Column(name = "id", nullable = false, length = 64)
    private String id;

    @Version
    @Column(name = "entity_version", nullable = false)
    private long version;

    @Column(name = "transaction_id", nullable = false, length = 64)
    private String transactionId;

    @Column(name = "realm_id", nullable = false, length = 64)
    private String realmId;

    @Column(name = "client_id", nullable = false, length = 255)
    private String clientId;

    @Column(name = "user_id", nullable = false, length = 64)
    private String userId;

    @Column(name = "code_challenge", nullable = false, length = 128)
    private String codeChallenge;

    @Column(name = "code_challenge_method", nullable = false, length = 16)
    private String codeChallengeMethod;

    @Column(name = "device_key_thumbprint", length = 128)
    private String deviceKeyThumbprint;

    @Column(name = "authentication_methods", length = 255)
    private String authenticationMethods;

    @Column(name = "authenticated_at", nullable = false)
    private Instant authenticatedAt;

    @Column(name = "issued_at", nullable = false)
    private Instant issuedAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "consumed_at")
    private Instant consumedAt;

    @Column(name = "code_hash", nullable = false, unique = true, length = 128)
    private String codeHash;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public long getVersion() {
        return version;
    }

    public void setVersion(long version) {
        this.version = version;
    }

    public String getTransactionId() {
        return transactionId;
    }

    public void setTransactionId(String transactionId) {
        this.transactionId = transactionId;
    }

    public String getRealmId() {
        return realmId;
    }

    public void setRealmId(String realmId) {
        this.realmId = realmId;
    }

    public String getClientId() {
        return clientId;
    }

    public void setClientId(String clientId) {
        this.clientId = clientId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }

    public String getCodeChallenge() {
        return codeChallenge;
    }

    public void setCodeChallenge(String codeChallenge) {
        this.codeChallenge = codeChallenge;
    }

    public String getCodeChallengeMethod() {
        return codeChallengeMethod;
    }

    public void setCodeChallengeMethod(String codeChallengeMethod) {
        this.codeChallengeMethod = codeChallengeMethod;
    }

    public String getDeviceKeyThumbprint() {
        return deviceKeyThumbprint;
    }

    public void setDeviceKeyThumbprint(String deviceKeyThumbprint) {
        this.deviceKeyThumbprint = deviceKeyThumbprint;
    }

    public String getAuthenticationMethods() {
        return authenticationMethods;
    }

    public void setAuthenticationMethods(String authenticationMethods) {
        this.authenticationMethods = authenticationMethods;
    }

    public Instant getAuthenticatedAt() {
        return authenticatedAt;
    }

    public void setAuthenticatedAt(Instant authenticatedAt) {
        this.authenticatedAt = authenticatedAt;
    }

    public Instant getIssuedAt() {
        return issuedAt;
    }

    public void setIssuedAt(Instant issuedAt) {
        this.issuedAt = issuedAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public Instant getConsumedAt() {
        return consumedAt;
    }

    public void setConsumedAt(Instant consumedAt) {
        this.consumedAt = consumedAt;
    }

    public String getCodeHash() {
        return codeHash;
    }

    public void setCodeHash(String codeHash) {
        this.codeHash = codeHash;
    }
}
