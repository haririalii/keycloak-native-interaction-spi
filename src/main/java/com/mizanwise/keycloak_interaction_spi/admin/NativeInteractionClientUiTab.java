package com.mizanwise.keycloak_interaction_spi.admin;

import com.mizanwise.keycloak_interaction_spi.authentication.NativeClientConfig;
import org.keycloak.Config;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.services.ui.extend.UiTabProvider;
import org.keycloak.services.ui.extend.UiTabProviderFactory;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class NativeInteractionClientUiTab implements UiTabProvider, UiTabProviderFactory<ComponentModel> {

    private static final String TAB_ID = "Native Interaction";
    private static final String TAB_KEY = "native-interaction";
    private static final String CLIENT_SETTINGS_PATH = "/:realm/clients/:clientId/:tab?";

    @Override
    public String getId() {
        return TAB_ID;
    }

    @Override
    public String getHelpText() {
        return "Configure per-client settings for the native interaction flow.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return ProviderConfigurationBuilder.create()
                .property()
                .name(NativeClientConfig.ENABLED)
                .label("Enable native interaction")
                .helpText("Allows this client to start and redeem native interaction flows.")
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .defaultValue(NativeClientConfig.DEFAULT_ENABLED)
                .add()
                .property()
                .name(NativeClientConfig.REQUIRE_ATTESTATION)
                .label("Require attestation")
                .helpText("Reject interaction start requests unless attestation verification succeeds.")
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .defaultValue(NativeClientConfig.DEFAULT_REQUIRE_ATTESTATION)
                .add()
                .property()
                .name(NativeClientConfig.REQUIRE_DEVICE_BINDING)
                .label("Require device binding")
                .helpText("Require a device public key during interaction start.")
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .defaultValue(NativeClientConfig.DEFAULT_REQUIRE_DEVICE_BINDING)
                .add()
                .property()
                .name(NativeClientConfig.REQUIRE_TOTP)
                .label("Require TOTP")
                .helpText("Require users to enroll in authenticator-app TOTP if they have no TOTP credential.")
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .defaultValue(NativeClientConfig.DEFAULT_REQUIRE_TOTP)
                .add()
                .property()
                .name(NativeClientConfig.TRANSACTION_TTL)
                .label("Transaction TTL (seconds)")
                .helpText("Lifetime of the interaction handle.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue(Long.toString(NativeClientConfig.DEFAULT_TRANSACTION_TTL))
                .add()
                .property()
                .name(NativeClientConfig.INTERACTION_CODE_TTL)
                .label("Interaction code TTL (seconds)")
                .helpText("Lifetime of the issued interaction code.")
                .type(ProviderConfigProperty.STRING_TYPE)
                .defaultValue(Long.toString(NativeClientConfig.DEFAULT_INTERACTION_CODE_TTL))
                .add()
                .build();
    }

    @Override
    public String getPath() {
        return CLIENT_SETTINGS_PATH;
    }

    @Override
    public Map<String, String> getParams() {
        Map<String, String> params = new HashMap<>();
        params.put("tab", TAB_KEY);
        return params;
    }

    @Override
    public void onCreate(KeycloakSession session, RealmModel realm, ComponentModel model) {
        syncConfigAndClientAttributes(realm, model);
    }

    @Override
    public void onUpdate(KeycloakSession session, RealmModel realm, ComponentModel oldModel, ComponentModel newModel) {
        syncConfigAndClientAttributes(realm, newModel);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    private void syncConfigAndClientAttributes(RealmModel realm, ComponentModel model) {
        String clientId = model.getParentId();
        if (clientId == null || clientId.isBlank()) {
            return;
        }

        ClientModel client = realm.getClientById(clientId);
        if (client == null) {
            return;
        }

        syncAttribute(client, model, NativeClientConfig.ENABLED, Boolean.toString(NativeClientConfig.DEFAULT_ENABLED));
        syncAttribute(client, model, NativeClientConfig.REQUIRE_ATTESTATION, Boolean.toString(NativeClientConfig.DEFAULT_REQUIRE_ATTESTATION));
        syncAttribute(client, model, NativeClientConfig.REQUIRE_DEVICE_BINDING, Boolean.toString(NativeClientConfig.DEFAULT_REQUIRE_DEVICE_BINDING));
        syncAttribute(client, model, NativeClientConfig.REQUIRE_TOTP, Boolean.toString(NativeClientConfig.DEFAULT_REQUIRE_TOTP));
        syncAttribute(client, model, NativeClientConfig.TRANSACTION_TTL, Long.toString(NativeClientConfig.DEFAULT_TRANSACTION_TTL));
        syncAttribute(client, model, NativeClientConfig.INTERACTION_CODE_TTL, Long.toString(NativeClientConfig.DEFAULT_INTERACTION_CODE_TTL));
    }

    private void syncAttribute(ClientModel client, ComponentModel model, String key, String defaultValue) {
        String value = model.get(key);
        if (value == null) {
            String clientValue = client.getAttribute(key);
            if (clientValue == null || clientValue.isBlank()) {
                model.put(key, defaultValue);
            } else {
                model.put(key, clientValue);
            }
            return;
        }

        if (value.isBlank()) {
            client.removeAttribute(key);
            model.put(key, defaultValue);
            return;
        }

        client.setAttribute(key, value);
    }
}
