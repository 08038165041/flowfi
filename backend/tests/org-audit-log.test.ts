/**
 * Tests for issue #444: organization audit-log export with verifiable pagination.
 *
 * Coverage:
 *   - Role isolation: OWNER/ADMIN see all events; MEMBER sees only own events
 *   - Revoked membership events are present in the export
 *   - Cursor replay: same cursor returns the same next page
 *   - Cursor mismatch: cursor from one query rejected against a different query
 *   - Redaction: invitation secrets and unrelated fields never appear
 *   - Concurrent audit events: ordering is deterministic
 *   - Export respects eventTypeFilter
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

vi.mock('../src/lib/prisma.js', () => ({ prisma: {}, default: {} }));
vi.mock('../src/logger.js', () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import {
  exportOrgAuditLog,
  __orgAuditTestUtils,
  type OrgAuditEvent,
  type OrgAuditLogQuery,
} from '../src/services/org-audit-log.service.js';

const ORG_A = 'org-aaaa';
const ORG_B = 'org-bbbb';
const NETWORK = 'testnet';
const OWNER = 'GDNSSYSCSSJ2MGKR6CBONKBXLJWRPHWJSQ6NJX5WKYTBTHF3MVQHQTX';
const ADMIN = 'GCEZWKCA5VLDNRLN3RPRJMRZOX3Z6G5CHCGVCXRQ6RNQO7I67FZTNFP';
const MEMBER_A = 'GBUQWP3BOUZX34TOND2QV7QQ7K7VJTG7HY5NJCA6TKPW6RJMHFPJBHC';
const MEMBER_B = 'GDQNBKXZNKK7LXBDIPB5VEHZKTLJJUZYYXJSBHWZXKJFLZMZQESVJKB';

function appendMemberInvited(opts: {
  actor?: string;
  target: string;
  org?: string;
  network?: string;
  id?: string;
  occurredAt?: string;
}): OrgAuditEvent {
  return __orgAuditTestUtils.appendEvent({
    organizationId: opts.org ?? ORG_A,
    network: opts.network ?? NETWORK,
    eventType: 'member.invited',
    actorWalletAddress: opts.actor ?? OWNER,
    targetWalletAddress: opts.target,
    id: opts.id,
    occurredAt: opts.occurredAt,
  });
}

function appendMemberRemoved(opts: {
  actor?: string;
  target: string;
  org?: string;
  network?: string;
  id?: string;
  occurredAt?: string;
}): OrgAuditEvent {
  return __orgAuditTestUtils.appendEvent({
    organizationId: opts.org ?? ORG_A,
    network: opts.network ?? NETWORK,
    eventType: 'member.removed',
    actorWalletAddress: opts.actor ?? OWNER,
    targetWalletAddress: opts.target,
    id: opts.id,
    occurredAt: opts.occurredAt,
  });
}

function appendRoleChanged(opts: {
  actor?: string;
  target: string;
  newRole: 'OWNER' | 'ADMIN' | 'MEMBER';
  previousRole: 'OWNER' | 'ADMIN' | 'MEMBER';
  org?: string;
  network?: string;
}): OrgAuditEvent {
  return __orgAuditTestUtils.appendEvent({
    organizationId: opts.org ?? ORG_A,
    network: opts.network ?? NETWORK,
    eventType: 'role.changed',
    actorWalletAddress: opts.actor ?? OWNER,
    targetWalletAddress: opts.target,
    newRole: opts.newRole,
    previousRole: opts.previousRole,
  });
}

beforeEach(() => {
  __orgAuditTestUtils.clearAll();
});

afterEach(() => {
  __orgAuditTestUtils.clearAll();
});

// ─── Role isolation ───────────────────────────────────────────────────────────

describe('role isolation', () => {
  it('OWNER sees all events in the organization', () => {
    appendMemberInvited({ target: MEMBER_A });
    appendMemberInvited({ target: MEMBER_B });
    appendMemberRemoved({ target: MEMBER_A });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
    });

    expect(page.events).toHaveLength(3);
    expect(page.redacted).toBe(false);
  });

  it('ADMIN sees all events in the organization', () => {
    appendMemberInvited({ target: MEMBER_A });
    appendRoleChanged({ target: MEMBER_A, newRole: 'ADMIN', previousRole: 'MEMBER' });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: ADMIN,
      callerRole: 'ADMIN',
    });

    expect(page.events).toHaveLength(2);
    expect(page.redacted).toBe(false);
  });

  it('MEMBER sees only events where they are the actor or target', () => {
    appendMemberInvited({ actor: OWNER, target: MEMBER_A });
    appendMemberInvited({ actor: OWNER, target: MEMBER_B });
    appendRoleChanged({ actor: OWNER, target: MEMBER_A, newRole: 'ADMIN', previousRole: 'MEMBER' });
    appendMemberRemoved({ actor: OWNER, target: MEMBER_B }); // MEMBER_B is removed — not visible to MEMBER_A

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: MEMBER_A,
      callerRole: 'MEMBER',
    });

    // MEMBER_A should see: invited(target=MEMBER_A) + role.changed(target=MEMBER_A)
    expect(page.events).toHaveLength(2);
    expect(page.redacted).toBe(true);
    for (const event of page.events) {
      expect(
        event.actorWalletAddress === MEMBER_A || event.targetWalletAddress === MEMBER_A,
      ).toBe(true);
    }
  });

  it('MEMBER sees events where they are the actor', () => {
    appendMemberInvited({ actor: MEMBER_A, target: MEMBER_B });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: MEMBER_A,
      callerRole: 'MEMBER',
    });

    expect(page.events).toHaveLength(1);
  });
});

// ─── Revoked membership events ────────────────────────────────────────────────

describe('revoked membership events', () => {
  it('removal events are visible in the audit log', () => {
    appendMemberInvited({ target: MEMBER_A });
    appendMemberRemoved({ target: MEMBER_A, actor: OWNER });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
    });

    const removals = page.events.filter((e) => e.eventType === 'member.removed');
    expect(removals).toHaveLength(1);
    expect(removals[0]!.targetWalletAddress).toBe(MEMBER_A);
  });
});

// ─── Verifiable pagination / cursor replay ────────────────────────────────────

describe('cursor replay', () => {
  it('fetches pages sequentially with cursors', () => {
    for (let i = 0; i < 7; i++) {
      appendMemberInvited({ target: MEMBER_A });
    }

    const page1 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 3,
    });

    expect(page1.events).toHaveLength(3);
    expect(page1.nextCursor).not.toBeNull();

    const page2 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 3,
      cursor: page1.nextCursor!,
    });

    expect(page2.events).toHaveLength(3);
    expect(page2.nextCursor).not.toBeNull();

    const page3 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 3,
      cursor: page2.nextCursor!,
    });

    expect(page3.events).toHaveLength(1);
    expect(page3.nextCursor).toBeNull();
  });

  it('replaying the same cursor returns the same page', () => {
    for (let i = 0; i < 5; i++) {
      appendMemberInvited({ target: MEMBER_A });
    }

    const page1 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 2,
    });

    const page2a = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 2,
      cursor: page1.nextCursor!,
    });

    const page2b = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 2,
      cursor: page1.nextCursor!,
    });

    expect(page2a.events.map((e) => e.id)).toEqual(page2b.events.map((e) => e.id));
  });

  it('cursor mismatch: cursor from org A rejected against org B', () => {
    appendMemberInvited({ target: MEMBER_A, org: ORG_A });
    appendMemberInvited({ target: MEMBER_A, org: ORG_A });

    const page1 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 1,
    });

    expect(() =>
      exportOrgAuditLog({
        organizationId: ORG_B,
        network: NETWORK,
        callerWalletAddress: OWNER,
        callerRole: 'OWNER',
        limit: 1,
        cursor: page1.nextCursor!,
      }),
    ).toThrow();
  });

  it('cursor mismatch: cursor from OWNER query rejected for MEMBER query', () => {
    appendMemberInvited({ target: MEMBER_A });
    appendMemberInvited({ target: MEMBER_A });

    const ownerPage1 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 1,
    });

    // A MEMBER query has a different cursor context (includes callerWalletAddress in filters).
    expect(() =>
      exportOrgAuditLog({
        organizationId: ORG_A,
        network: NETWORK,
        callerWalletAddress: MEMBER_A,
        callerRole: 'MEMBER',
        limit: 1,
        cursor: ownerPage1.nextCursor!,
      }),
    ).toThrow();
  });

  it('tampered cursor is rejected', () => {
    appendMemberInvited({ target: MEMBER_A });
    appendMemberInvited({ target: MEMBER_A });

    const page1 = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      limit: 1,
    });

    // Flip a byte in the cursor to simulate tampering.
    const tampered = page1.nextCursor!.slice(0, -1) + 'X';

    expect(() =>
      exportOrgAuditLog({
        organizationId: ORG_A,
        network: NETWORK,
        callerWalletAddress: OWNER,
        callerRole: 'OWNER',
        limit: 1,
        cursor: tampered,
      }),
    ).toThrow();
  });
});

// ─── Redaction ────────────────────────────────────────────────────────────────

describe('redaction', () => {
  it('exported events never contain token or secret fields', () => {
    appendMemberInvited({ target: MEMBER_A });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
    });

    for (const event of page.events) {
      const keys = Object.keys(event);
      expect(keys).not.toContain('token');
      expect(keys).not.toContain('secret');
      expect(keys).not.toContain('invitationToken');
      expect(keys).not.toContain('password');
      expect(keys).not.toContain('seq'); // internal field must not be exposed
    }
  });

  it('exported events contain only the documented public fields', () => {
    appendMemberInvited({ target: MEMBER_A });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
    });

    const event = page.events[0]!;
    const allowedKeys = new Set([
      'id',
      'organizationId',
      'network',
      'eventType',
      'occurredAt',
      'actorWalletAddress',
      'targetWalletAddress',
      'newRole',
      'previousRole',
      'reason',
    ]);
    for (const key of Object.keys(event)) {
      expect(allowedKeys.has(key)).toBe(true);
    }
  });
});

// ─── Event type filter ────────────────────────────────────────────────────────

describe('eventTypeFilter', () => {
  it('filters to the requested event type only', () => {
    appendMemberInvited({ target: MEMBER_A });
    appendMemberRemoved({ target: MEMBER_A });
    appendRoleChanged({ target: MEMBER_A, newRole: 'ADMIN', previousRole: 'MEMBER' });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
      eventTypeFilter: 'role.changed',
    });

    expect(page.events).toHaveLength(1);
    expect(page.events[0]!.eventType).toBe('role.changed');
  });
});

// ─── Concurrent events ordering ───────────────────────────────────────────────

describe('concurrent event ordering', () => {
  it('events at the same timestamp are disambiguated by sequence number', () => {
    const ts = new Date(Date.now()).toISOString();
    const ev1 = __orgAuditTestUtils.appendEvent({
      organizationId: ORG_A,
      network: NETWORK,
      eventType: 'member.invited',
      actorWalletAddress: OWNER,
      targetWalletAddress: MEMBER_A,
      occurredAt: ts,
    });
    const ev2 = __orgAuditTestUtils.appendEvent({
      organizationId: ORG_A,
      network: NETWORK,
      eventType: 'member.invited',
      actorWalletAddress: OWNER,
      targetWalletAddress: MEMBER_B,
      occurredAt: ts, // same timestamp
    });

    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
    });

    // Both events present and in insertion order (seq disambiguates).
    const ids = page.events.map((e) => e.id);
    expect(ids).toContain(ev1.id);
    expect(ids).toContain(ev2.id);
    expect(ids.indexOf(ev1.id)).toBeLessThan(ids.indexOf(ev2.id));
  });
});

// ─── Empty org ────────────────────────────────────────────────────────────────

describe('empty organization', () => {
  it('returns an empty page with no cursor for an org with no events', () => {
    const page = exportOrgAuditLog({
      organizationId: ORG_A,
      network: NETWORK,
      callerWalletAddress: OWNER,
      callerRole: 'OWNER',
    });

    expect(page.events).toHaveLength(0);
    expect(page.nextCursor).toBeNull();
  });
});
