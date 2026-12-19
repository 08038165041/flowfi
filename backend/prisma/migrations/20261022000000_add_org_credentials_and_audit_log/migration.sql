-- Migration: add org_credential and org_audit_event tables (issues #445, #444)
--
-- Compatibility notes:
--   - New tables only; no existing schema changes.
--   - OrgCredential is scoped by (organizationId, network) so the same
--     credential name can exist on testnet and mainnet independently.
--   - OrgAuditEvent uses a stable (occurredAt, seq) ordering column to allow
--     deterministic cursor-based pagination even when multiple events land at
--     the same wall-clock millisecond.
--   - Invitation secrets are excluded from OrgAuditEvent by schema: the
--     `invitationToken` column is intentionally absent.

-- Organization-scoped API credentials (#445)
CREATE TABLE IF NOT EXISTS "OrgCredential" (
    "id"              TEXT      NOT NULL,
    "organizationId"  TEXT      NOT NULL,
    "network"         TEXT      NOT NULL,
    "issuedBy"        TEXT      NOT NULL,
    "name"            TEXT      NOT NULL,
    "keyPrefix"       TEXT      NOT NULL,
    "secretSalt"      TEXT      NOT NULL,
    "secretHash"      TEXT      NOT NULL,
    "scopes"          TEXT[]    NOT NULL DEFAULT '{}',
    "createdAt"       BIGINT    NOT NULL,
    "expiresAt"       BIGINT    NOT NULL,
    "lastUsedAt"      BIGINT,
    "revokedAt"       BIGINT,
    "revokedBy"       TEXT,
    "revokedReason"   TEXT,

    CONSTRAINT "OrgCredential_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "OrgCredential_keyPrefix_key"
    ON "OrgCredential" ("keyPrefix");

CREATE INDEX IF NOT EXISTS "OrgCredential_organizationId_network_idx"
    ON "OrgCredential" ("organizationId", "network");

CREATE INDEX IF NOT EXISTS "OrgCredential_issuedBy_idx"
    ON "OrgCredential" ("issuedBy");

-- Organization audit events (#444)
CREATE TABLE IF NOT EXISTS "OrgAuditEvent" (
    "id"                   TEXT        NOT NULL,
    "organizationId"       TEXT        NOT NULL,
    "network"              TEXT        NOT NULL,
    "eventType"            TEXT        NOT NULL,
    "occurredAt"           TIMESTAMPTZ NOT NULL DEFAULT now(),
    "seq"                  BIGSERIAL   NOT NULL,
    "actorWalletAddress"   TEXT,
    "targetWalletAddress"  TEXT,
    "newRole"              TEXT,
    "previousRole"         TEXT,
    "reason"               TEXT,
    -- invitationToken intentionally absent (issue #444 redaction requirement)

    CONSTRAINT "OrgAuditEvent_pkey" PRIMARY KEY ("id")
);

-- Stable cursor-based pagination: (organizationId, network, occurredAt, seq)
CREATE INDEX IF NOT EXISTS "OrgAuditEvent_org_network_time_seq_idx"
    ON "OrgAuditEvent" ("organizationId", "network", "occurredAt" ASC, "seq" ASC);

CREATE INDEX IF NOT EXISTS "OrgAuditEvent_eventType_idx"
    ON "OrgAuditEvent" ("eventType");

CREATE INDEX IF NOT EXISTS "OrgAuditEvent_actorWalletAddress_idx"
    ON "OrgAuditEvent" ("actorWalletAddress");

CREATE INDEX IF NOT EXISTS "OrgAuditEvent_targetWalletAddress_idx"
    ON "OrgAuditEvent" ("targetWalletAddress");
