CREATE TABLE "OrganizationAuditRetentionPolicy" (
  "organizationId" TEXT NOT NULL,
  "retentionDays" INTEGER NOT NULL DEFAULT 365,
  "legalHold" BOOLEAN NOT NULL DEFAULT false,
  "updatedBy" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "OrganizationAuditRetentionPolicy_pkey" PRIMARY KEY ("organizationId"),
  CONSTRAINT "OrganizationAuditRetentionPolicy_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "Organization"("id")
    ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "OrganizationAuditRetentionPolicy_retentionDays_check"
    CHECK ("retentionDays" BETWEEN 1 AND 3650)
);

CREATE INDEX "OrganizationAuditRetentionPolicy_legalHold_idx"
  ON "OrganizationAuditRetentionPolicy"("legalHold");

CREATE INDEX "AuditEvent_targetType_targetId_occurredAt_id_idx"
  ON "AuditEvent"("targetType", "targetId", "occurredAt", "id");

CREATE TABLE "LedgerRangeAttestation" (
  "id" TEXT NOT NULL,
  "startLedger" INTEGER NOT NULL,
  "endLedger" INTEGER NOT NULL,
  "eventDigest" TEXT NOT NULL,
  "payload" JSONB NOT NULL,
  "invalidatedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "LedgerRangeAttestation_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "LedgerRangeAttestation_range_check"
    CHECK ("startLedger" > 0 AND "endLedger" >= "startLedger")
);

CREATE INDEX "LedgerRangeAttestation_endLedger_invalidatedAt_idx"
  ON "LedgerRangeAttestation"("endLedger", "invalidatedAt");

CREATE TABLE "IndexerCompletenessIncident" (
  "id" TEXT NOT NULL,
  "eventId" TEXT NOT NULL,
  "eventType" TEXT NOT NULL,
  "txHash" TEXT NOT NULL,
  "ledgerSequence" INTEGER NOT NULL,
  "discardedBy" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "resolvedAt" TIMESTAMP(3),
  CONSTRAINT "IndexerCompletenessIncident_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "IndexerCompletenessIncident_eventId_eventType_key"
  ON "IndexerCompletenessIncident"("eventId", "eventType");
CREATE INDEX "IndexerCompletenessIncident_resolvedAt_ledgerSequence_idx"
  ON "IndexerCompletenessIncident"("resolvedAt", "ledgerSequence");

CREATE OR REPLACE FUNCTION reject_audit_event_mutation() RETURNS trigger AS $$
DECLARE
  held BOOLEAN;
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('flowfi.audit_retention_cleanup', true) = 'on'
     AND OLD."targetType" = 'organization' THEN
    SELECT "legalHold" INTO held
      FROM "OrganizationAuditRetentionPolicy"
      WHERE "organizationId" = OLD."targetId";
    IF COALESCE(held, false) THEN
      RAISE EXCEPTION 'organization audit events are protected by legal hold';
    END IF;
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'AuditEvent rows are immutable';
END;
$$ LANGUAGE plpgsql;
