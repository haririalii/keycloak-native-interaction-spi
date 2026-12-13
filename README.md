# Keycloak Native Interaction SPI

A Keycloak provider for browserless native authentication. The SPI exposes a step-based authentication API and a custom
OAuth grant that exchanges a short-lived interaction code for tokens. PKCE protects the code exchange.

## Features

- Realm endpoints for starting an interaction, identifying a user, and submitting a password
- A custom `interaction-code` grant at Keycloak's token endpoint
- Hashed, single-use interaction handles and codes
- PKCE `S256` validation
- Optional device public-key binding and an attestation-verifier extension point
- Per-client interaction settings in the Keycloak Admin Console
- Persistence for interaction transactions and codes

## Requirements

- Java 21
- Maven 3.9+
- Keycloak 26.7.1 (the version used to compile this project)

## Build

```bash
mvn clean verify
```

The provider JAR is created at `target/keycloak-native-interaction-spi-0.1.0-SNAPSHOT.jar`.

## Install

1. Copy the JAR into your Keycloak `providers/` directory.
2. Rebuild the Keycloak distribution with `bin/kc.sh build`.
3. Restart Keycloak.
4. Configure the client attributes described below.

For a local development server, mount the provider into a matching Keycloak container:

```bash
docker run --rm -p 8080:8080 \\
  -e KEYCLOAK_ADMIN=admin \\
  -e KEYCLOAK_ADMIN_PASSWORD=admin \\
  -v "$PWD/target/keycloak-native-interaction-spi-0.1.0-SNAPSHOT.jar:/opt/keycloak/providers/keycloak-native-interaction-spi.jar" \\
  quay.io/keycloak/keycloak:26.7.1 \\
  start-dev --features=declarative-ui
```

For production deployments, run `kc.sh build` as part of the image build before starting Keycloak.

## Authentication flow

1. `POST /realms/{realm}/native-auth/interactions` with `clientId`, a PKCE `codeChallenge`, and
   `codeChallengeMethod: "S256"`.
2. Submit the username to `POST /realms/{realm}/native-auth/interactions/{interactionHandle}/steps/user-identifier`.
3. Submit the password to `POST /realms/{realm}/native-auth/interactions/{interactionHandle}/steps/password`.
4. If the password response contains `next.type`, submit the authenticator code to
   `/steps/otp` or `/steps/otp-enrollment` on the same interaction.
5. Exchange the returned `interactionCode` at `POST /realms/{realm}/protocol/openid-connect/token` using the
   `interaction-code` grant and the original PKCE `code_verifier`.

A password-only example is available in [`scripts/run-native-flow.sh`](scripts/run-native-flow.sh). See
the [frontend integration guide](docs/frontend-native-auth-flow.md) for request and response examples.

## Client configuration

The client must exist and be enabled. Set `nativeInteractionEnabled=true` on each client that should use the flow. The
declarative Admin Console tab is available when Keycloak is started with the `declarative-ui` feature and provides these
per-client settings:

| Attribute                               | Default | Description                                       |
|-----------------------------------------|---------|---------------------------------------------------|
| `nativeInteractionEnabled`              | `false` | Allows the client to use the flow                 |
| `nativeInteractionRequireAttestation`   | `true`  | Requires a successful attestation check           |
| `nativeInteractionRequireDeviceBinding` | `true`  | Requires a device public key at interaction start |
| `nativeInteractionRequireTotp`          | `false` | Requires TOTP enrollment for users without TOTP. Enrolled users always verify TOTP. |
| `nativeInteractionTransactionTtl`       | `300`   | Interaction lifetime in seconds                   |
| `nativeInteractionInteractionCodeTtl`   | `60`    | Interaction-code lifetime in seconds              |

Numeric values fall back to secure defaults when absent or invalid. The code lifetime cannot exceed the transaction
lifetime.

The bundled attestation verifier is a no-op implementation for development and controlled testing. It is disabled by
default. Do not enable it in production. Configure a real verifier by implementing `AttestationVerifier` before allowing
attestation-protected clients to authenticate.

## Development

Run the unit tests and package the provider with:

```bash
mvn clean verify
```

The shell examples require `curl`, `jq`, and `openssl`. Device keys are generated locally by
`scripts/generate-device-key.sh`; private keys and local output are excluded by `.gitignore`.

## License

No license has been assigned yet.
