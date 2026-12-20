import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { prisma } from '../lib/prisma.js';

const DEFAULT_RETENTION_DAYS = 365;
const MAX_RETENTION_DAYS = 3650;
const MAX_PAGE_SIZE = 200;

interface AuditCursor {
  organizationId: string;
  principal: string;
  snapshot: { occurredAt: string; id: string };
  after: { occurredAt: string; id: string };
  retentionCutoff: string | null;
  policyUpdatedAt: string | null;
}

interface AuditEventRow {
  id: string;
  occurredAt: Date;
  actor: string;
  requestId: string | null;
  action: string;
  targetType: string;
  targetId: string;
  outcome: string;
}

export class OrganizationAuditExportError extends Error {
  constructor(message: string, public readonly statusCode: number) {
    super(message);
    this.name = 'OrganizationAuditExportError';
  }
}

function cursorSecret(): string {
  const secret = process.env.AUDIT_EXPORT_CURSOR_SECRET;
  if (!secret || secret.length < 32) {
    throw new OrganizationAuditExportError(
      'Audit export cursor signing is not configured',
      503,
    );
  }
  return secret;
}

function signCursor(cursor: AuditCursor): string {
  const payload = Buffer.from(JSON.stringify(cursor)).toString('base64url');
  const signature = createHmac('sha256', cursorSecret()).update(payload).digest('base64url');
  return `${payload}.${signature}`;
}

function readCursor(
  token: string,
  organizationId: string,
  principal: string,
): AuditCursor {
  const [payload, signature, extra] = token.split('.');
  if (!payload || !signature || extra !== undefined) {
    throw new OrganizationAuditExportError('Invalid audit export cursor', 400);
  }

  const expected = createHmac('sha256', cursorSecret()).update(payload).digest();
  let actual: Buffer;
  try {
    actual = Buffer.from(signature, 'base64url');
  } catch {
    throw new OrganizationAuditExportError('Invalid audit export cursor', 400);
  }
  if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) {
    throw new OrganizationAuditExportError('Invalid audit export cursor', 400);
  }

  try {
    const parsed: unknown = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      !('organizationId' in parsed) ||
      !('principal' in parsed) ||
      !('snapshot' in parsed) ||
      !('after' in parsed)
    ) {
      throw new Error('Invalid cursor payload');
    }
    const cursor = parsed as AuditCursor;
    if (
      cursor.organizationId !== organizationId ||
      cursor.principal !== principal ||
      !cursor.snapshot ||
      !cursor.after ||
      !Number.isFinite(Date.parse(cursor.snapshot.occurredAt)) ||
      !Number.isFinite(Date.parse(cursor.after.occurredAt)) ||
      (cursor.retentionCutoff !== null &&
        !Number.isFinite(Date.parse(cursor.retentionCutoff))) ||
      (cursor.policyUpdatedAt !== null &&
        !Number.isFinite(Date.parse(cursor.policyUpdatedAt))) ||
      typeof cursor.snapshot.id !== 'string' ||
      typeof cursor.after.id !== 'string'
    ) {
      throw new Error('Invalid cursor scope');
    }
    return cursor;
  } catch {
    throw new OrganizationAuditExportError('Invalid audit export cursor', 400);
  }
}

export async function exportOrganizationAuditEvents(input: {
  organizationId: string;
  principal: string;
  limit: number;
  cursor?: string;
}): Promise<{
  exportId: string;
  snapshot: { occurredAt: string; id: string };
  events: AuditEventRow[];
  nextCursor: string | null;
}> {
  const { organizationId, principal } = input;
  const limit = Math.max(1, Math.min(MAX_PAGE_SIZE, Math.floor(input.limit)));
  const priorCursor = input.cursor
    ? readCursor(input.cursor, organizationId, principal)
    : null;

  return prisma.$transaction(async (tx) => {
    const snapshot = priorCursor?.snapshot ?? await tx.$queryRaw<
      Array<{ id: string; occurredAt: Date }>
    >`
      SELECT "id", "occurredAt"
      FROM "AuditEvent"
      WHERE "targetType" = 'organization' AND "targetId" = ${organizationId}
      ORDER BY "occurredAt" DESC, "id" DESC
      LIMIT 1
    `.then((rows) => ({
      id: rows[0]?.id ?? '',
      occurredAt: rows[0]?.occurredAt.toISOString() ?? new Date().toISOString(),
    }));

    const [policy] = await tx.$queryRaw<
      Array<{ retentionDays: number; legalHold: boolean; updatedAt: Date }>
    >`
      SELECT "retentionDays", "legalHold", "updatedAt"
      FROM "OrganizationAuditRetentionPolicy"
      WHERE "organizationId" = ${organizationId}
      LIMIT 1
    `;
    const policyUpdatedAt = policy?.updatedAt.toISOString() ?? null;
    if (priorCursor && priorCursor.policyUpdatedAt !== policyUpdatedAt) {
      throw new OrganizationAuditExportError(
        'Audit retention policy changed during export; start a new export',
        409,
      );
    }
    const retentionDays = policy?.retentionDays ?? DEFAULT_RETENTION_DAYS;
    const cutoff = priorCursor
      ? priorCursor.retentionCutoff
        ? new Date(priorCursor.retentionCutoff)
        : null
      : policy?.legalHold
        ? null
        : new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);
    const after = priorCursor?.after ?? null;

    const rows = await tx.$queryRaw<AuditEventRow[]>`
      SELECT "id", "occurredAt", "actor", "requestId", "action",
             "targetType", "targetId", "outcome"
      FROM "AuditEvent"
      WHERE "targetType" = 'organization'
        AND "targetId" = ${organizationId}
        AND ("occurredAt", "id") <= (${new Date(snapshot.occurredAt)}, ${snapshot.id})
        AND (${cutoff}::timestamp IS NULL OR "occurredAt" >= ${cutoff})
        AND (${after?.occurredAt ?? null}::timestamp IS NULL OR
             ("occurredAt", "id") > (${after?.occurredAt ?? null}::timestamp, ${after?.id ?? ''}))
      ORDER BY "occurredAt" ASC, "id" ASC
      LIMIT ${limit + 1}
    `;
    const hasMore = rows.length > limit;
    const events = hasMore ? rows.slice(0, limit) : rows;
    const exportId = randomUUID();
    const last = events.at(-1);
    const nextCursor =
      hasMore && last
        ? signCursor({
            organizationId,
            principal,
            snapshot,
            after: { occurredAt: last.occurredAt.toISOString(), id: last.id },
            retentionCutoff: cutoff?.toISOString() ?? null,
            policyUpdatedAt,
          })
        : null;

    await tx.$executeRaw`
      INSERT INTO "AuditEvent"
        ("id", "actor", "action", "targetType", "targetId", "outcome", "metadata")
      VALUES (
        ${exportId}, ${principal}, 'organization.audit.export', 'organization',
        ${organizationId}, 'success',
        ${JSON.stringify({
          organizationId,
          principal,
          snapshot,
          exportedEvents: events.length,
          pageSize: limit,
        })}::jsonb
      )
    `;

    return { exportId, snapshot, events, nextCursor };
  }, { isolationLevel: 'RepeatableRead' });
}

export async function updateOrganizationAuditRetention(input: {
  organizationId: string;
  principal: string;
  retentionDays: number;
  legalHold: boolean;
}): Promise<{ retentionDays: number; legalHold: boolean; removedEvents: number }> {
  if (
    !Number.isInteger(input.retentionDays) ||
    input.retentionDays < 1 ||
    input.retentionDays > MAX_RETENTION_DAYS
  ) {
    throw new OrganizationAuditExportError(
      `retentionDays must be an integer from 1 to ${MAX_RETENTION_DAYS}`,
      400,
    );
  }

  return prisma.$transaction(async (tx) => {
    const [policy] = await tx.$queryRaw<
      Array<{ retentionDays: number; legalHold: boolean }>
    >`
      INSERT INTO "OrganizationAuditRetentionPolicy"
        ("organizationId", "retentionDays", "legalHold", "updatedBy", "createdAt", "updatedAt")
      VALUES (
        ${input.organizationId}, ${input.retentionDays}, ${input.legalHold},
        ${input.principal}, NOW(), NOW()
      )
      ON CONFLICT ("organizationId") DO UPDATE SET
        "retentionDays" = EXCLUDED."retentionDays",
        "legalHold" = EXCLUDED."legalHold",
        "updatedBy" = EXCLUDED."updatedBy",
        "updatedAt" = NOW()
      RETURNING "retentionDays", "legalHold"
    `;

    let removedEvents = 0;
    if (!input.legalHold) {
      await tx.$executeRaw`SET LOCAL flowfi.audit_retention_cleanup = 'on'`;
      removedEvents = await tx.$executeRaw`
        DELETE FROM "AuditEvent"
        WHERE "targetType" = 'organization'
          AND "targetId" = ${input.organizationId}
          AND "occurredAt" < NOW() - (${input.retentionDays} * INTERVAL '1 day')
      `;
    }

    await tx.$executeRaw`
      INSERT INTO "AuditEvent"
        ("id", "actor", "action", "targetType", "targetId", "outcome", "metadata")
      VALUES (
        ${randomUUID()}, ${input.principal}, 'organization.audit.retention.updated',
        'organization', ${input.organizationId}, 'success',
        ${JSON.stringify({
          retentionDays: policy?.retentionDays ?? input.retentionDays,
          legalHold: policy?.legalHold ?? input.legalHold,
          removedEvents,
        })}::jsonb
      )
    `;
    return {
      retentionDays: policy?.retentionDays ?? input.retentionDays,
      legalHold: policy?.legalHold ?? input.legalHold,
      removedEvents,
    };
  }, { isolationLevel: 'Serializable' });
}
