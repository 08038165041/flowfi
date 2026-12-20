# Organization API Credentials

> Issue #445 — Capability-scoped organization API credentials

## Overview

Organization API credentials allow automation integrations to authenticate against
organization-scoped endpoints with an explicit, server-enforced capability set.
Unlike wallet-scoped credentials (which inherit the wallet's full access), org
credentials carry a bounded scope and are tied to a specific organization and
Stellar network.

## Token format

Org credentials use the prefix `ffok_` (FlowFi Org Key):

```
ffok_test_<8-hex>_<base64url-body>   # testnet
ffok_live_<8-hex>_<base64url-body>   # mainnet
```

The public prefix (`ffok_test_<8-hex>`) is safe to log and display.
The full token is the secret and must never be logged.

## Issuing a credential

```http
POST /v1/organizations/{organizationId}/credentials
Authorization: Bearer <wallet-jwt>
Content-Type: application/json

{
  "name": "Payroll automation",
  "scopes": ["streams:read", "streams:write"],
  "expiresInSeconds": 2592000
}
```

**Response** (`201 Created`):

```json
{
  "credential": { "id": "...", "keyPrefix": "ffok_test_...", "scopes": [...], "status": "active", ... },
  "secret": "ffok_test_abcdef01_<body>",
  "warning": "Store this secret now. It will not be shown again."
}
```

The `secret` is returned **once**. Store it securely before discarding the response.

## Scope limits by role

| Role   | Allowed scopes |
|--------|----------------|
| OWNER  | All scopes |
| ADMIN  | All scopes |
| MEMBER | `streams:read`, `events:read`, `webhooks:read`, `exports:read` |

Requesting a write scope as a MEMBER returns `403 SCOPE_ESCALATION`.

## Available scopes

| Scope | Description |
|-------|-------------|
| `streams:read` | Read stream state and history |
| `streams:write` | Create and mutate streams |
| `events:read` | Read stream events |
| `webhooks:read` | Read webhook configurations |
| `webhooks:write` | Create and update webhooks |
| `exports:read` | Download exports |
| `exports:write` | Trigger exports |

## Token lifetime and rotation

- Default TTL: **30 days**
- Minimum TTL: **60 seconds**
- Maximum TTL: **365 days**

Org credentials do not support rotation with a grace window (unlike wallet credentials).
Revoke the old credential and issue a new one:

```http
DELETE /v1/organizations/{organizationId}/credentials/{credentialId}
```

## Revocation

```http
DELETE /v1/organizations/{organizationId}/credentials/{credentialId}
Authorization: Bearer <wallet-jwt>
Content-Type: application/json

{ "reason": "key-leaked" }
```

Revocation is immediate and idempotent. Presenting a revoked credential returns
`401 CREDENTIAL_REVOKED`.

## Network and org binding

A credential issued for org A on testnet cannot be used against org B or mainnet.
Cross-org and cross-network presentations return `401 CREDENTIAL_ORG_MISMATCH`.

## Security considerations

- Credentials can never create or manage other credentials (requires a wallet-signed session).
- Privilege escalation through role claims in route parameters is blocked.
- Only a salted SHA-256 digest of the secret is stored; plaintext secrets are never persisted or logged.
- The `Cache-Control: no-store` header is set on all credential lifecycle responses.

## Credential audit log

```http
GET /v1/organizations/{organizationId}/credentials/{credentialId}/audit?limit=50
```

Returns lifecycle events (`created`, `revoked`, `auth_succeeded`, `auth_failed`,
`scope_denied`) for the credential. Requires OWNER or ADMIN role.
