# Frontend Integration Guide: Native Interaction Login

This document is for the frontend team to integrate with the current native interaction login flow exposed by this SPI.

Current scope:

- Only `user_pass` is supported right now.
- That means the implemented flow is: username -> password -> token exchange.
- TOTP and passkey are not available yet.
- TOTP and passkey will be added later on the backend, so FE should keep the UI flexible for additional steps, but
  should only implement `user_pass` for now.

## What FE should build

The frontend should implement a step-based login flow with these screens/actions:

1. Start interaction
2. Submit username
3. Submit password
4. Exchange `interactionCode` for tokens

The backend currently returns these next steps:

- `USER_IDENTIFIER`
- `PASSWORD`

There is no OTP, passkey, or WebAuthn step in the current implementation.

## Base endpoints

Assuming realm `demo`, the relevant endpoints are:

- `POST /realms/demo/native-auth/interactions`
- `POST /realms/demo/native-auth/interactions/{interactionHandle}/identify`
- `POST /realms/demo/native-auth/interactions/{interactionHandle}/password`
- `POST /realms/demo/protocol/openid-connect/token`

In production, replace `demo` with the actual realm name.

## End-to-end flow

### 1. Start interaction

Frontend generates a PKCE `code_verifier` and derived `code_challenge` using `S256`, then calls:

```http
POST /realms/{realm}/native-auth/interactions
Content-Type: application/json
```

Example request:

```json
{
  "clientId": "native-app",
  "codeChallenge": "<pkce-code-challenge>",
  "codeChallengeMethod": "S256"
}
```

Optional fields supported by the API:

```json
{
  "devicePublicKey": "<optional-device-public-key>",
  "attestation": "<optional-attestation>"
}
```

Example success response:

```json
{
  "interactionHandle": "<handle>",
  "expiresIn": 300,
  "next": {
    "type": "USER_IDENTIFIER"
  }
}
```

FE requirements:

- Store `code_verifier` in memory until token exchange is complete.
- Store `interactionHandle` for the rest of the login flow.
- Expect `next.type` to be `USER_IDENTIFIER`.

### 2. Submit username

```http
POST /realms/{realm}/native-auth/interactions/{interactionHandle}/identify
Content-Type: application/json
```

Example request:

```json
{
  "username": "alice"
}
```

Example success response:

```json
{
  "next": {
    "type": "PASSWORD"
  }
}
```

Important note:

- The backend intentionally proceeds to the password step even if the username does not exist, to avoid leaking account
  existence.
- FE should not try to infer whether the username is valid from this step.

### 3. Submit password

```http
POST /realms/{realm}/native-auth/interactions/{interactionHandle}/password
Content-Type: application/json
```

Example request:

```json
{
  "password": "<user-password>"
}
```

Example success response:

```json
{
  "interactionCode": "<interaction-code>",
  "expiresIn": 60
}
```

Invalid credentials response:

```http
401 Unauthorized
```

```json
{
  "error": "INVALID_CREDENTIALS"
}
```

FE requirements:

- If password is accepted, immediately exchange the returned `interactionCode`.
- If `INVALID_CREDENTIALS` is returned, show a generic login error.

### 4. Exchange interaction code for tokens

```http
POST /realms/{realm}/protocol/openid-connect/token
Content-Type: application/x-www-form-urlencoded
```

Required form fields:

- `grant_type=urn:bank:params:oauth:grant-type:interaction-code`
- `client_id=<client-id>`
- `interaction_code=<interactionCode>`
- `code_verifier=<original-pkce-code-verifier>`

Optional:

- `scope=<requested-scope>`
- `client_secret=<secret>` for confidential clients

Example request body:

```text
grant_type=urn:bank:params:oauth:grant-type:interaction-code
client_id=native-app
interaction_code=<interactionCode>
code_verifier=<codeVerifier>
scope=openid
```

Example success response:

```json
{
  "access_token": "<access-token>",
  "refresh_token": "<refresh-token>",
  "id_token": "<id-token>",
  "token_type": "Bearer",
  "expires_in": 300
}
```

## UX guidance for FE

- Build this as a multi-step login flow, not a single token request.
- Keep the step orchestration generic so we can add TOTP and passkey later without redesigning everything.
- For now, only surface the `user_pass` method in the UI.
- Do not show TOTP, OTP, or passkey options yet.
- Treat username and password failures as generic authentication failures.
- If the interaction expires, restart the flow from step 1.

## Suggested frontend state model

Recommended transient state:

- `method = "user_pass"`
- `interactionHandle`
- `interactionExpiresIn`
- `username`
- `codeVerifier`
- `interactionCode`

Recommended step enum:

- `START`
- `USER_IDENTIFIER`
- `PASSWORD`
- `TOKEN_EXCHANGE`
- `DONE`
- `ERROR`

## Error handling

Common backend errors FE should handle:

- `INVALID_REQUEST`
- `INTERACTION_EXPIRED`
- `INVALID_CREDENTIALS`
- OAuth token errors such as `invalid_request` and `invalid_grant`

Recommended FE behavior:

- `INTERACTION_EXPIRED`: restart the login flow and ask the user to try again
- `INVALID_CREDENTIALS`: show generic invalid username/password message
- `invalid_grant`: restart the flow because the interaction code may be expired, invalid, or already used

## Reference script

The exact backend flow is already demonstrated in:

- [scripts/run-native-flow.sh](/Users/ali/Documents/ChatGPT/keycloak-interaction-code-spi/scripts/run-native-flow.sh)

That script is the best reference for FE integration because it performs the same steps in order:

1. Generate PKCE verifier/challenge
2. Start interaction
3. Identify user
4. Submit password
5. Redeem interaction code for tokens

## Important implementation note

Please implement only `user_pass` now.

Planned next phases:

- TOTP step
- Passkey step

Those are not yet supported by the current SPI, so FE should avoid exposing them until the backend endpoints and step
types are added.
