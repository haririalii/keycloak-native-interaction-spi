package io.github.haririalii.keycloak.interaction.persistence;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.NamedQuery;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

@Entity
@Table(name = "kc_native_auth_tx")
@NamedQuery(
        name = "NativeAuthenticationTransactionEntity.findByHandleHash",
        query = "select t from NativeAuthenticationTransactionEntity t where t.handleHash = :handleHash"
)
@NamedQuery(
        name = "NativeAuthenticationTransactionEntity.deleteExpired",
        query = "delete from NativeAuthenticationTransactionEntity t where t.expiresAt < :cutoff"
)
public class NativeAuthenticationTransactionEntity {

    @Id
    @Column(name = "id", nullable = false, length = 64)
    private String id;

    @Version
    @Column(name = "entity_version", nullable = false)
    private long version;

    @Column(name = "realm_id", nullable = false, length = 64)
    private String realmId;

    @Column(name = "client_id", nullable = false, length = 255)
    private String clientId;

    @Column(name = "user_id", length = 64)
    private String userId;

    @Column(name = "status", nullable = false, length = 32)
    private String status;

    @Column(name = "current_step", nullable = false, length = 32)
    private String currentStep;

    @Column(name = "code_challenge", nullable = false, length = 128)
    private String codeChallenge;

    @Column(name = "code_challenge_method", nullable = false, length = 16)
    private String codeChallengeMethod;

    @Column(name = "device_key_thumbprint", length = 128)
    private String deviceKeyThumbprint;

    @Column(name = "attestation_status", length = 64)
    private String attestationStatus;

    @Column(name = "authentication_methods", length = 255)
    private String authenticationMethods;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "authenticated_at")
    private Instant authenticatedAt;

    @Column(name = "failed_attempts", nullable = false)
    private int failedAttempts;

    @Column(name = "handle_hash", nullable = false, unique = true, length = 128)
    private String handleHash;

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

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public String getCurrentStep() {
        return currentStep;
    }

    public void setCurrentStep(String currentStep) {
        this.currentStep = currentStep;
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

    public String getAttestationStatus() {
        return attestationStatus;
    }

    public void setAttestationStatus(String attestationStatus) {
        this.attestationStatus = attestationStatus;
    }

    public String getAuthenticationMethods() {
        return authenticationMethods;
    }

    public void setAuthenticationMethods(String authenticationMethods) {
        this.authenticationMethods = authenticationMethods;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public Instant getAuthenticatedAt() {
        return authenticatedAt;
    }

    public void setAuthenticatedAt(Instant authenticatedAt) {
        this.authenticatedAt = authenticatedAt;
    }

    public int getFailedAttempts() {
        return failedAttempts;
    }

    public void setFailedAttempts(int failedAttempts) {
        this.failedAttempts = failedAttempts;
    }

    public String getHandleHash() {
        return handleHash;
    }

    public void setHandleHash(String handleHash) {
        this.handleHash = handleHash;
    }
}
