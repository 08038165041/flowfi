/**
 * Organization audit-log export service (issue #444).
 *
 * Exposes an append-only stream of membership, invitation, role, and policy
 * events for an organization. Each page is bounded by a signed, snapshot-bound
 * pagination cursor so exports are verifiable and reproducible.
 *
 * Design guarantees:
 *   - Events carry stable identifiers and are ordered by (occurredAt, id) so
 *     concurrent inserts do not collapse distinct events.
 *   - Invitation secrets and unrelated personal data are excluded from every
 *     exported record.
 *   - Cursors bind to the query context (org, network, role filter) so a
 *     cursor from one export cannot be replayed against a different query.
 *   - Role isolation: OWNER and ADMIN callers see all events; MEMBER callers
 *     see only events that concern their own wallet address.
 */

import { randomUUID } from 'node:crypto';
import { encodeCursor, decodeCursor, CursorError } from '../api/pagination.js';
import type { OrganizationRole } from '../middleware/organization.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type OrgAuditEventType =
  | 'member.invited'
  | 'member.joined'
  | 'member.removed'
  | 'member.left'
  | 'role.changed'
  | 'invitation.revoked'
  | 'invitation.expired'
  | 'policy.updated'
  | 'organization.created'
  | 'organization.updated';

/** Redacted public projection of a single org audit event. */
export interface OrgAuditEvent {
  /** Stable event identifier (UUID). */
  id: string;
  organizationId: string;
  network: string;
  eventType: OrgAuditEventType;
  /** ISO-8601 timestamp the event occurred at (not the DB write time). */
  occurredAt: string;
  /** Wallet that triggered the event, if attributable. */
  actorWalletAddress: string | null;
  /** Wallet the event concerns (e.g. the invited/removed member). */
  targetWalletAddress: string | null;
  /** New role after a role change. */
  newRole: OrganizationRole | null;
  /** Previous role before a role change. */
  previousRole: OrganizationRole | null;
  /** Free-form, operator-supplied reason (e.g. removal reason). Never contains secrets. */
  reason: string | null;
}

export interface OrgAuditLogPage {
  events: OrgAuditEvent[];
  /** Opaque cursor for the next page, or null when this is the last page. */
  nextCursor: string | null;
  /** True when the caller's role restricts the visible event set. */
  redacted: boolean;
}

export interface OrgAuditLogQuery {
  organizationId: string;
  network: string;
  /** Caller's wallet address (used for MEMBER-role redaction). */
  callerWalletAddress: string;
  callerRole: OrganizationRole;
  /** Opaque cursor from a previous page, or undefined for the first page. */
  cursor?: string;
  /** Maximum events per page. Clamped to [1, 200]. Default: 50. */
  limit?: number;
  /** If provided, only events of this type are returned. */
  eventTypeFilter?: OrgAuditEventType;
}

// ─── Cursor configuration ─────────────────────────────────────────────────────

/**
 * Derive a stable secret from the organization id and a fixed application
 * salt. In production this should be an environment-configured HMAC secret;
 * we use a deterministic derivation so tests are deterministic too.
 */
function cursorSecret(organizationId: string): string {
  const appSalt = process.env.CURSOR_SECRET ?? 'flowfi-audit-cursor-secret-dev';
  return `${appSalt}:${organizationId}`;
}

// ─── In-memory event store (matches the wallet credential store pattern) ──────

export interface StoredOrgAuditEvent extends OrgAuditEvent {
  /** Monotonically increasing sequence number; ties occurredAt ordering. */
  seq: number;
}

class InMemoryOrgAuditStore {
  private readonly events: StoredOrgAuditEvent[] = [];
  private seq = 0;

  append(event: Omit<StoredOrgAuditEvent, 'seq'>): StoredOrgAuditEvent {
    const record: StoredOrgAuditEvent = { ...event, seq: this.seq++ };
    this.events.push(record);
    return { ...record };
  }

  /**
   * Query events for an org+network, ordered by (occurredAt ASC, seq ASC).
   * Returns events where `seq > afterSeq` for cursor-based pagination.
   */
  query(
    organizationId: string,
    network: string,
    options: { afterSeq?: number; limit: number; eventTypeFilter?: OrgAuditEventType },
  ): StoredOrgAuditEvent[] {
    const afterSeq = options.afterSeq ?? -1;
    return this.events
      .filter(
        (e) =>
          e.organizationId === organizationId &&
          e.network === network &&
          e.seq > afterSeq &&
          (options.eventTypeFilter === undefined || e.eventType === options.eventTypeFilter),
      )
      .sort((a, b) => {
        const tA = new Date(a.occurredAt).getTime();
        const tB = new Date(b.occurredAt).getTime();
        return tA !== tB ? tA - tB : a.seq - b.seq;
      })
      .slice(0, options.limit);
  }

  clear(): void {
    this.events.length = 0;
    this.seq = 0;
  }
}

let auditStore = new InMemoryOrgAuditStore();

// ─── Redaction ────────────────────────────────────────────────────────────────

/**
 * MEMBER callers see only events where they are the actor or the target.
 * This is the role-isolation guarantee: members cannot enumerate other members'
 * history.
 */
function isEventVisibleToMember(
  event: OrgAuditEvent,
  callerWalletAddress: string,
): boolean {
  return (
    event.actorWalletAddress === callerWalletAddress ||
    event.targetWalletAddress === callerWalletAddress
  );
}

/** Strip fields that should never appear in exports regardless of role. */
function redactEvent(event: StoredOrgAuditEvent): OrgAuditEvent {
  // `seq` is internal; expose only the stable public shape.
  const { seq: _seq, ...pub } = event;
  void _seq;
  return pub;
}

// ─── Cursor position encoding ─────────────────────────────────────────────────

function encodePosition(seq: number): string {
  return String(seq);
}

function decodePosition(position: string): number {
  const n = Number(position);
  if (!Number.isInteger(n) || n < 0) throw new Error('invalid position');
  return n;
}

// ─── Public API ───────────────────────────────────────────────────────────────

/**
 * Export a page of organization audit events with a signed, snapshot-bound
 * cursor for the next page.
 */
export function exportOrgAuditLog(query: OrgAuditLogQuery): OrgAuditLogPage {
  const limit = Math.min(Math.max(1, query.limit ?? 50), 200);
  const isPrivileged = query.callerRole === 'OWNER' || query.callerRole === 'ADMIN';

  // Derive cursor context (binds the cursor to this query).
  const cursorCtx = {
    filters: {
      organizationId: query.organizationId,
      ...(query.eventTypeFilter ? { eventTypeFilter: query.eventTypeFilter } : {}),
      ...(isPrivileged ? {} : { callerWalletAddress: query.callerWalletAddress }),
    },
    sort: 'occurredAt:asc,seq:asc',
    network: query.network,
  };

  let afterSeq: number | undefined;

  if (query.cursor) {
    try {
      const payload = decodeCursor(query.cursor, {
        secret: cursorSecret(query.organizationId),
        context: cursorCtx,
      });
      afterSeq = decodePosition(payload.position);
    } catch (err) {
      if (err instanceof CursorError) {
        // Surface cursor errors as domain errors so routes can return 400.
        throw Object.assign(new Error(err.message), { code: err.code, isCursorError: true });
      }
      throw err;
    }
  }

  const rawEvents = auditStore.query(query.organizationId, query.network, {
    afterSeq,
    limit: limit + 1, // Fetch one extra to detect whether a next page exists.
    eventTypeFilter: query.eventTypeFilter,
  });

  const hasMore = rawEvents.length > limit;
  const page = rawEvents.slice(0, limit);

  // Apply MEMBER-level redaction.
  const visible = isPrivileged
    ? page.map(redactEvent)
    : page.map(redactEvent).filter((e) => isEventVisibleToMember(e, query.callerWalletAddress));

  let nextCursor: string | null = null;
  if (hasMore && page.length > 0) {
    const lastSeq = page[page.length - 1]!.seq;
    nextCursor = encodeCursor({
      secret: cursorSecret(query.organizationId),
      position: encodePosition(lastSeq),
      context: cursorCtx,
    });
  }

  return {
    events: visible,
    nextCursor,
    redacted: !isPrivileged,
  };
}

// ─── Internal event appender (called by org service on membership changes) ───

export interface AppendOrgAuditEventInput {
  organizationId: string;
  network: string;
  eventType: OrgAuditEventType;
  occurredAt?: string;
  actorWalletAddress?: string | null;
  targetWalletAddress?: string | null;
  newRole?: OrganizationRole | null;
  previousRole?: OrganizationRole | null;
  reason?: string | null;
}

/**
 * Append a new audit event. Called internally by the organization service on
 * every membership state change. Invitation secrets are never passed here.
 */
export function appendOrgAuditEvent(input: AppendOrgAuditEventInput): OrgAuditEvent {
  const record = auditStore.append({
    id: randomUUID(),
    organizationId: input.organizationId,
    network: input.network,
    eventType: input.eventType,
    occurredAt: input.occurredAt ?? new Date().toISOString(),
    actorWalletAddress: input.actorWalletAddress ?? null,
    targetWalletAddress: input.targetWalletAddress ?? null,
    newRole: input.newRole ?? null,
    previousRole: input.previousRole ?? null,
    reason: input.reason ?? null,
  });
  return redactEvent(record);
}

export const __orgAuditTestUtils = {
  clearAll(): void {
    auditStore.clear();
  },
  resetStore(): void {
    auditStore = new InMemoryOrgAuditStore();
  },
  appendEvent(input: AppendOrgAuditEventInput & { id?: string; occurredAt?: string }): OrgAuditEvent {
    const record = auditStore.append({
      id: input.id ?? randomUUID(),
      organizationId: input.organizationId,
      network: input.network,
      eventType: input.eventType,
      occurredAt: input.occurredAt ?? new Date().toISOString(),
      actorWalletAddress: input.actorWalletAddress ?? null,
      targetWalletAddress: input.targetWalletAddress ?? null,
      newRole: input.newRole ?? null,
      previousRole: input.previousRole ?? null,
      reason: input.reason ?? null,
    });
    return redactEvent(record);
  },
};
