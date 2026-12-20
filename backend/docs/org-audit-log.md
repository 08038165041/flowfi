# Organization Audit Log Export

> Issue #444 — Organization audit-log export with verifiable pagination

## Overview

The audit log export surfaces the authorized append-only history of membership,
invitation, role, and policy events for an organization. It is designed for owner
review without requiring access to internal operator logs.

## Endpoint

```http
GET /v1/organizations/{organizationId}/audit-log
Authorization: Bearer <wallet-jwt>
```

### Query parameters

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `network` | string | server default | `testnet` or `mainnet` |
| `cursor` | string | — | Signed page cursor from a previous response |
| `limit` | integer | 50 | Events per page (1–200) |
| `eventType` | string | — | Filter to a single event type |

### Response

```json
{
  "events": [
    {
      "id": "uuid",
      "organizationId": "...",
      "network": "testnet",
      "eventType": "member.invited",
      "occurredAt": "2025-01-01T00:00:00.000Z",
      "actorWalletAddress": "G...",
      "targetWalletAddress": "G...",
      "newRole": null,
      "previousRole": null,
      "reason": null
    }
  ],
  "nextCursor": "<signed-cursor>",
  "redacted": false
}
```

`nextCursor` is `null` when this is the last page.
`redacted: true` when the caller's role restricts the visible set (MEMBER).

## Event types

| Event type | Triggered by |
|------------|--------------|
| `organization.created` | Creating an organization |
| `organization.updated` | Updating organization settings |
| `member.invited` | Issuing a membership invitation |
| `member.joined` | Accepting an invitation |
| `member.removed` | Removing a member |
| `member.left` | A member leaving voluntarily |
| `role.changed` | Changing a member's role |
| `invitation.revoked` | Revoking a pending invitation |
| `invitation.expired` | An invitation expiring without acceptance |
| `policy.updated` | Updating an organization-level policy |

## Role access

| Role | Visible events |
|------|----------------|
| OWNER | All events in the organization |
| ADMIN | All events in the organization |
| MEMBER | Only events where the member is the actor or the subject |

## Verifiable pagination

Cursors are HMAC-signed and bound to the query context (organization ID, network,
event type filter, and caller role). A cursor from one query cannot be replayed
against a different query:

- Different organization → `CURSOR_MISMATCH`
- Different network → `CURSOR_MISMATCH`
- OWNER cursor used in a MEMBER query → `CURSOR_MISMATCH`
- Tampered cursor → `CURSOR_TAMPERED`
- Expired cursor (>15 minutes) → `CURSOR_EXPIRED`

Events at the same `occurredAt` timestamp are disambiguated by an internal
sequence number so concurrent inserts never produce duplicate or reordered pages.

## Redaction guarantees

The following fields are **never** present in exported records:

- Invitation tokens or secrets
- Wallet private keys or signing material
- Unrelated personal data not attributable to this organization

The exported event shape is stable: `id`, `organizationId`, `network`,
`eventType`, `occurredAt`, `actorWalletAddress`, `targetWalletAddress`,
`newRole`, `previousRole`, `reason`.

## Event retention

Events are retained for the lifetime of the organization. Removing a member does
not purge their historical events from the audit log; the removal itself appears
as a `member.removed` event.

## Example: paginating the full history

```bash
# First page
curl -H "Authorization: Bearer $TOKEN" \
  "https://api.flowfi.com/v1/organizations/$ORG_ID/audit-log?limit=100"

# Subsequent page (use cursor from previous response)
curl -H "Authorization: Bearer $TOKEN" \
  "https://api.flowfi.com/v1/organizations/$ORG_ID/audit-log?limit=100&cursor=$NEXT_CURSOR"
```

## Example: filter to role changes only

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://api.flowfi.com/v1/organizations/$ORG_ID/audit-log?eventType=role.changed"
```
