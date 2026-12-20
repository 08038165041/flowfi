# Organization report visibility and audit exports

## Treasury report fields

`GET /v1/organizations/:organizationId/treasury/summary` applies this
allowlist on the server before serializing its response:

| Field | OWNER | ADMIN | MEMBER |
| --- | --- | --- | --- |
| `organizationId`, `network`, `sourceLedger`, `reconciliationStatus`, `computedAt` | visible | visible | visible |
| `assets`, `recordedFees`, `outstandingLiabilities` | visible | visible | omitted |
| Individual wallet details and private remittance references | never returned | never returned | never returned |

Unknown fields are omitted by the projection. A new report field is therefore
not exposed until it is explicitly added to the role matrix in
`src/services/organization-report-projection.service.ts`. Exports and webhook
payloads must use the same projection before serialization; they must not
reconstruct reports from unprojected database rows.

The current treasury aggregation still reads the legacy global stream/event
tables, which do not carry an organization foreign key. The MEMBER response is
limited to chain freshness metadata rather than exposing those unscoped
financial aggregates. Organization-scoped financial totals require an explicit
organization-to-resource relationship before they can safely be made visible.

## Organization audit export

`GET /v1/organizations/:organizationId/audit-events/export` is restricted to
OWNER and ADMIN memberships. It returns organization-targeted audit events in
stable `(occurredAt, id)` order with a fixed snapshot and a continuation cursor
signed by `AUDIT_EXPORT_CURSOR_SECRET` (minimum 32 characters). A cursor is
bound to both the organization and requesting wallet; tampered or cross-scope
cursors are rejected. Pages are capped at 200 events.
The exported event projection deliberately omits arbitrary `before`, `after`,
and `metadata` JSON, which could contain private references. Only the stable
audit envelope is included. This export is available to OWNER and ADMIN roles;
MEMBER has no audit-export permission.

Every page records the organization, principal, fixed snapshot, and page size
as an immutable `organization.audit.export` audit event.

`PUT /v1/organizations/:organizationId/audit-retention` is OWNER-only and takes
`retentionDays` (1–3650) and `legalHold` (boolean). With legal hold enabled, no
organization audit rows are removed. Otherwise the policy update removes only
expired audit rows whose target is that organization. Chain-derived events,
ledger checkpoints, and financial records are not retention targets. The
database trigger independently blocks those deletions unless the scoped
retention transaction is active and the organization is not on legal hold.

Configure `AUDIT_EXPORT_CURSOR_SECRET` before enabling audit exports. Rotate it
deliberately: outstanding continuation cursors will stop validating.
