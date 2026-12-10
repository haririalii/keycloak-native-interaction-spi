package io.github.haririalii.keycloak.interaction.persistence;

import java.util.List;

import org.keycloak.connections.jpa.entityprovider.JpaEntityProvider;

public class NativeInteractionJpaEntityProvider implements JpaEntityProvider {

    @Override
    public List<Class<?>> getEntities() {
        return List.of(NativeAuthenticationTransactionEntity.class, InteractionCodeEntity.class);
    }

    @Override
    public String getChangelogLocation() {
        return "META-INF/native-interaction-changelog.xml";
    }

    @Override
    public String getFactoryId() {
        return NativeInteractionJpaEntityProviderFactory.ID;
    }

    @Override
    public void close() {
    }
}
