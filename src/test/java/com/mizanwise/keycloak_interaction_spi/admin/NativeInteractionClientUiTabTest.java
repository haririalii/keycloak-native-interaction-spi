package com.mizanwise.keycloak_interaction_spi.admin;

import com.mizanwise.keycloak_interaction_spi.authentication.NativeClientConfig;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ProviderConfigProperty;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NativeInteractionClientUiTabTest {

    private final NativeInteractionClientUiTab tab = new NativeInteractionClientUiTab();

    @Test
    void exposesClientSettingsTabMetadata() {
        assertEquals("Native Interaction", tab.getId());
        assertEquals("/:realm/clients/:clientId/:tab?", tab.getPath());
        assertEquals(Map.of("tab", "native-interaction"), tab.getParams());
    }

    @Test
    void exposesClientAttributeFields() {
        List<ProviderConfigProperty> properties = tab.getConfigProperties();

        assertEquals(6, properties.size());
        assertEquals(NativeClientConfig.ENABLED, properties.get(0).getName());
        assertEquals(ProviderConfigProperty.BOOLEAN_TYPE, properties.get(0).getType());
        assertEquals(NativeClientConfig.REQUIRE_TOTP, properties.get(3).getName());
        assertEquals(false, properties.get(3).getDefaultValue());
        assertEquals(NativeClientConfig.INTERACTION_CODE_TTL, properties.get(5).getName());
    }

    @Test
    void writesSubmittedValuesToClientAttributes() {
        Map<String, String> attributes = new HashMap<>();
        ClientModel client = client(attributes);
        RealmModel realm = realm("client-123", client);
        ComponentModel model = new ComponentModel();
        model.setParentId("client-123");
        model.put(NativeClientConfig.ENABLED, "true");
        model.put(NativeClientConfig.REQUIRE_ATTESTATION, "false");
        model.put(NativeClientConfig.REQUIRE_DEVICE_BINDING, "true");
        model.put(NativeClientConfig.REQUIRE_TOTP, "true");
        model.put(NativeClientConfig.TRANSACTION_TTL, "180");
        model.put(NativeClientConfig.INTERACTION_CODE_TTL, "45");

        tab.onCreate(null, realm, model);

        assertEquals("true", attributes.get(NativeClientConfig.ENABLED));
        assertEquals("false", attributes.get(NativeClientConfig.REQUIRE_ATTESTATION));
        assertEquals("true", attributes.get(NativeClientConfig.REQUIRE_DEVICE_BINDING));
        assertEquals("true", attributes.get(NativeClientConfig.REQUIRE_TOTP));
        assertEquals("180", attributes.get(NativeClientConfig.TRANSACTION_TTL));
        assertEquals("45", attributes.get(NativeClientConfig.INTERACTION_CODE_TTL));
    }

    @Test
    void hydratesMissingSubmittedValuesFromClientAttributes() {
        Map<String, String> attributes = new HashMap<>();
        attributes.put(NativeClientConfig.ENABLED, "true");
        attributes.put(NativeClientConfig.REQUIRE_ATTESTATION, "false");
        attributes.put(NativeClientConfig.REQUIRE_DEVICE_BINDING, "true");
        attributes.put(NativeClientConfig.TRANSACTION_TTL, "180");
        attributes.put(NativeClientConfig.INTERACTION_CODE_TTL, "45");

        ClientModel client = client(attributes);
        RealmModel realm = realm("client-123", client);
        ComponentModel model = new ComponentModel();
        model.setParentId("client-123");

        tab.onUpdate(null, realm, new ComponentModel(), model);

        assertEquals("true", model.get(NativeClientConfig.ENABLED));
        assertEquals("false", model.get(NativeClientConfig.REQUIRE_ATTESTATION));
        assertEquals("true", model.get(NativeClientConfig.REQUIRE_DEVICE_BINDING));
        assertEquals("180", model.get(NativeClientConfig.TRANSACTION_TTL));
        assertEquals("45", model.get(NativeClientConfig.INTERACTION_CODE_TTL));
    }

    @Test
    void removesAttributeWhenFieldIsBlank() {
        Map<String, String> attributes = new HashMap<>();
        attributes.put(NativeClientConfig.INTERACTION_CODE_TTL, "60");
        ClientModel client = client(attributes);
        RealmModel realm = realm("client-123", client);
        ComponentModel oldModel = new ComponentModel();
        ComponentModel newModel = new ComponentModel();
        newModel.setParentId("client-123");
        newModel.put(NativeClientConfig.INTERACTION_CODE_TTL, "");

        tab.onUpdate(null, realm, oldModel, newModel);

        assertTrue(!attributes.containsKey(NativeClientConfig.INTERACTION_CODE_TTL));
        assertEquals(Long.toString(NativeClientConfig.DEFAULT_INTERACTION_CODE_TTL),
                newModel.get(NativeClientConfig.INTERACTION_CODE_TTL));
    }

    private ClientModel client(Map<String, String> attributes) {
        return (ClientModel) Proxy.newProxyInstance(
                ClientModel.class.getClassLoader(),
                new Class<?>[]{ClientModel.class},
                (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "setAttribute":
                            attributes.put((String) args[0], (String) args[1]);
                            return null;
                        case "removeAttribute":
                            attributes.remove((String) args[0]);
                            return null;
                        case "getAttribute":
                            return attributes.get((String) args[0]);
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "equals":
                            return proxy == args[0];
                        case "toString":
                            return "ClientModelProxy";
                        default:
                            throw new UnsupportedOperationException(method.getName());
                    }
                }
        );
    }

    private RealmModel realm(String expectedClientId, ClientModel client) {
        return (RealmModel) Proxy.newProxyInstance(
                RealmModel.class.getClassLoader(),
                new Class<?>[]{RealmModel.class},
                (proxy, method, args) -> {
                    if ("getClientById".equals(method.getName())) {
                        return expectedClientId.equals(args[0]) ? client : null;
                    }
                    if ("hashCode".equals(method.getName())) {
                        return System.identityHashCode(proxy);
                    }
                    if ("equals".equals(method.getName())) {
                        return proxy == args[0];
                    }
                    if ("toString".equals(method.getName())) {
                        return "RealmModelProxy";
                    }
                    throw new UnsupportedOperationException(method.getName());
                }
        );
    }
}
