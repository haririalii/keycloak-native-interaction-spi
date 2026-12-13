# Frontend Integration Guide: Native Interaction Login

This document is for the frontend team to integrate with the current native interaction login flow exposed by this SPI.

Start an interaction, submit the username and password, and follow the returned step. Exchange the interaction code when
the server returns one. Accounts with a stored Keycloak TOTP credential verify an authenticator code. Clients with
`nativeInteractionRequireTotp=true` also prompt unenrolled users to set up an authenticator app.

## Base endpoints

Assuming realm `demo`, the relevant endpoints are:

- `POST /realms/demo/native-auth/interactions`
- `POST /realms/demo/native-auth/interactions/{interactionHandle}/steps/user-identifier`
- `POST /realms/demo/native-auth/interactions/{interactionHandle}/steps/password`
- `POST /realms/demo/native-auth/interactions/{interactionHandle}/steps/otp`
- `POST /realms/demo/native-auth/interactions/{interactionHandle}/steps/otp-enrollment`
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
POST /realms/{realm}/native-auth/interactions/{interactionHandle}/steps/user-identifier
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
POST /realms/{realm}/native-auth/interactions/{interactionHandle}/steps/password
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

- Exchange `interactionCode` when present. Follow `next.type` when the response contains a challenge.
- If `INVALID_CREDENTIALS` is returned, show a generic login error.

### 4. Verify or enroll TOTP

A user with a stored TOTP credential receives:

```json
{"next":{"type":"OTP"}}
```

Ask for the current authenticator code and submit it to `/steps/otp` using the same interaction handle.

An unenrolled user on a client that requires TOTP receives a setup challenge:

```json
{
  "next": {
    "type": "OTP_ENROLLMENT",
    "setupKey": "<base32-setup-key>",
    "algorithm": "SHA1",
    "digits": 6,
    "period": 30
  }
}
```

Display the setup key and the TOTP parameters for manual entry into an authenticator app. Keep the setup key in
memory and out of logs. Ask for the first generated code and submit it to `/steps/otp-enrollment`. Both OTP endpoints
take the same JSON body. Preserve leading zeros by sending the code as a string:

```json
{"code":"012345"}
```

A successful submission returns the same `interactionCode` response as password-only login. Keycloak saves the
credential when it accepts the enrollment code. If an account finishes enrolling through another native interaction,
the setup submission returns `next.type: OTP` so the user can verify the enrolled credential.

### 5. Exchange interaction code for tokens

```http
POST /realms/{realm}/protocol/openid-connect/token
Content-Type: application/x-www-form-urlencoded
```

Required form fields:

- `grant_type=urn:bank:params:oauth:grant-type:interaction-code`
- `client_id=<client-id>`
- `interaction_code=<interactionCode>`
- `code_verifier=<original-pkce-code-verifier>`
- `scope=<requested-scope>` such as `openid`

Confidential clients also send `client_secret=<secret>`.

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

## Error handling

| Response | Frontend behavior |
| --- | --- |
| `401 INVALID_CREDENTIALS` | Show a generic login error. |
| `401 INVALID_OTP` | Prompt for another authenticator code on the same interaction. |
| `429 OTP_RETRY_LIMIT` | Ask the user to wait. Five failed submissions within five minutes block further attempts for the account until that window ends. Starting another interaction shares the same limit. |
| `400 INTERACTION_EXPIRED` | Start a new interaction. |
| `400 INVALID_REQUEST` | Check endpoint order and request format. |
| OAuth `invalid_grant` | Start a new interaction. |

The password-only path is demonstrated in [scripts/run-native-flow.sh](../scripts/run-native-flow.sh).
