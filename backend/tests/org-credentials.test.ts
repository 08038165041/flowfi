/**
 * Tests for issue #445: capability-scoped organization API credentials.
 *
 * Authorization matrix covered:
 *   - read-only (MEMBER-issued) credentials can read but not write
 *   - scoped-mutation (ADMIN/OWNER-issued) credentials carry write scopes
 *   - expired credentials are rejected with CREDENTIAL_EXPIRED
 *   - revoked credentials are rejected with CREDENTIAL_REVOKED
 *   - cross-org credentials are rejected with CREDENTIAL_ORG_MISMATCH
 *   - cross-network credentials are rejected with CREDENTIAL_ORG_MISMATCH
 *   - privilege escalation (MEMBER requesting write scope) is blocked (403)
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

vi.mock('../src/lib/prisma.js', () => ({ prisma: {}, default: {} }));
vi.mock('../src/logger.js', () => ({
  default: { info: vi.fn(), warn: vi.fn(), error: vi.fn(), debug: vi.fn() },
}));

import {
  createOrgCredential,
  listOrgCredentials,
  getOrgCredential,
  revokeOrgCredential,
  verifyOrgCredential,
  listOrgCredentialAuditEvents,
  OrgCredentialError,
  ORG_ROLE_SCOPE_CEILING,
  __orgCredentialTestUtils,
} from '../src/services/org-credential.service.js';

const ORG_A = 'org-aaaa';
const ORG_B = 'org-bbbb';
const NETWORK = 'testnet';
const MAINNET = 'mainnet';
const OWNER_WALLET = 'GDNSSYSCSSJ2MGKR6CBONKBXLJWRPHWJSQ6NJX5WKYTBTHF3MVQHQTX';
const ADMIN_WALLET = 'GCEZWKCA5VLDNRLN3RPRJMRZOX3Z6G5CHCGVCXRQ6RNQO7I67FZTNFP';
const MEMBER_WALLET = 'GBUQWP3BOUZX34TOND2QV7QQ7K7VJTG7HY5NJCA6TKPW6RJMHFPJBHC';

beforeEach(() => {
  __orgCredentialTestUtils.clearAll();
});

afterEach(() => {
  __orgCredentialTestUtils.clearAll();
});

// ─── Creation ────────────────────────────────────────────────────────────────

describe('createOrgCredential', () => {
  it('creates a read-only credential for MEMBER role', () => {
    const result = createOrgCredential({
      organizationId: ORG_A,
      network: NETWORK,
      issuedBy: MEMBER_WALLET,
      issuerRole: 'MEMBER',
      name: 'CI pipeline',
      scopes: ['streams:read', 'events:read'],
    });

    expect(result.secret).toMatch(/^ffok_test_/);
    expect(result.warning).toContain('Store this secret now');
    expect(result.credential.scopes).toEqual(['streams:read', 'events:read']);
    expect(result.credential.status).toBe('active');
    expect(result.credential.issuedBy).toBe(MEMBER_WALLET);
  });

  it('creates a write-capable credential for ADMIN role', () => {
    const result = createOrgCredential({
      organizationId: ORG_A,
      network: NETWORK,
      issuedBy: ADMIN_WALLET,
      issuerRole: 'ADMIN',
      name: 'Payroll automation',
      scopes: ['streams:read', 'streams:write', 'webhooks:write'],
    });

    expect(result.credential.scopes).toEqual(['streams:read', 'streams:write', 'webhooks:write']);
  });

  it('blocks MEMBER role from requesting write scopes (privilege escalation)', () => {
    expect(() =>
      createOrgCredential({
        organizationId: ORG_A,
        network: NETWORK,
        issuedBy: MEMBER_WALLET,
        issuerRole: 'MEMBER',
        name: 'Escalation attempt',
        scopes: ['streams:write'],
      }),
    ).toThrow(OrgCredentialError);

    try {
      createOrgCredential({
        organizationId: ORG_A,
        network: NETWORK,
        issuedBy: MEMBER_WALLET,
        issuerRole: 'MEMBER',
        name: 'Escalation attempt',
        scopes: ['streams:write'],
      });
    } catch (err) {
      expect(err).toBeInstanceOf(OrgCredentialError);
      expect((err as OrgCredentialError).status).toBe(403);
      expect((err as OrgCredentialError).code).toBe('SCOPE_ESCALATION');
    }
  });

  it('rejects an empty scopes array', () => {
    expect(() =>
      createOrgCredential({
        organizationId: ORG_A,
        network: NETWORK,
        issuedBy: ADMIN_WALLET,
        issuerRole: 'ADMIN',
        name: 'No scopes',
        scopes: [],
      }),
    ).toThrow(OrgCredentialError);
  });

  it('rejects an unknown scope name', () => {
    expect(() =>
      createOrgCredential({
        organizationId: ORG_A,
        network: NETWORK,
        issuedBy: OWNER_WALLET,
        issuerRole: 'OWNER',
        name: 'Bad scope',
        scopes: ['admin:everything'],
      }),
    ).toThrow(OrgCredentialError);
  });

  it('rejects a name that is too long', () => {
    expect(() =>
      createOrgCredential({
        organizationId: ORG_A,
        network: NETWORK,
        issuedBy: OWNER_WALLET,
        issuerRole: 'OWNER',
        name: 'x'.repeat(101),
        scopes: ['streams:read'],
      }),
    ).toThrow(OrgCredentialError);
  });

  it('honours custom TTL', () => {
    const now = Date.now();
    const result = createOrgCredential({
      organizationId: ORG_A,
      network: NETWORK,
      issuedBy: OWNER_WALLET,
      issuerRole: 'OWNER',
      name: 'Short-lived',
      scopes: ['streams:read'],
      expiresInSeconds: 3600,
      now,
    });

    const expiresAt = new Date(result.credential.expiresAt).getTime();
    expect(expiresAt).toBe(now + 3600 * 1000);
  });
});

// ─── Listing ─────────────────────────────────────────────────────────────────

describe('listOrgCredentials', () => {
  it('lists credentials for an org+network', () => {
    createOrgCredential({ organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER', name: 'A', scopes: ['streams:read'] });
    createOrgCredential({ organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER', name: 'B', scopes: ['events:read'] });
    createOrgCredential({ organizationId: ORG_B, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER', name: 'C', scopes: ['streams:read'] });

    const list = listOrgCredentials(ORG_A, NETWORK);
    expect(list).toHaveLength(2);
  });

  it('excludes inactive credentials when includeInactive=false', () => {
    const now = Date.now();
    // Expired credential
    createOrgCredential({ organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER', name: 'Expired', scopes: ['streams:read'], expiresInSeconds: 60, now: now - 120_000 });
    createOrgCredential({ organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER', name: 'Active', scopes: ['streams:read'] });

    const active = listOrgCredentials(ORG_A, NETWORK, { includeInactive: false });
    expect(active).toHaveLength(1);
    expect(active[0]!.name).toBe('Active');
  });
});

// ─── Verification authorization matrix ───────────────────────────────────────

describe('verifyOrgCredential — authorization matrix', () => {
  it('passes a valid active credential', () => {
    const { secret } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Valid', scopes: ['streams:read'],
    });

    const result = verifyOrgCredential(secret, ORG_A, NETWORK);
    expect(result.ok).toBe(true);
  });

  it('rejects an expired credential', () => {
    const now = Date.now();
    const { secret } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Soon expired', scopes: ['streams:read'],
      expiresInSeconds: 60, now: now - 120_000,
    });

    const result = verifyOrgCredential(secret, ORG_A, NETWORK, { now });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe('CREDENTIAL_EXPIRED');
      expect(result.status).toBe(401);
    }
  });

  it('rejects a revoked credential', () => {
    const { secret, credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'To revoke', scopes: ['streams:read'],
    });
    revokeOrgCredential({ credentialId: credential.id, organizationId: ORG_A, network: NETWORK, revokedBy: OWNER_WALLET });

    const result = verifyOrgCredential(secret, ORG_A, NETWORK);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe('CREDENTIAL_REVOKED');
  });

  it('rejects a credential presented against the wrong org (cross-org)', () => {
    const { secret } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Org A cred', scopes: ['streams:read'],
    });

    const result = verifyOrgCredential(secret, ORG_B, NETWORK);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe('CREDENTIAL_ORG_MISMATCH');
  });

  it('rejects a credential presented against the wrong network (cross-network)', () => {
    const { secret } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Testnet cred', scopes: ['streams:read'],
    });

    const result = verifyOrgCredential(secret, ORG_A, MAINNET);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe('CREDENTIAL_ORG_MISMATCH');
  });

  it('rejects a read-only credential for a write scope (scope denial)', () => {
    const { secret } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: MEMBER_WALLET, issuerRole: 'MEMBER',
      name: 'Read only', scopes: ['streams:read'],
    });

    const result = verifyOrgCredential(secret, ORG_A, NETWORK, {
      requiredScopes: ['streams:write'],
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe('INSUFFICIENT_SCOPE');
      expect(result.status).toBe(403);
    }
  });

  it('allows a scoped-mutation credential that has the required write scope', () => {
    const { secret } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: ADMIN_WALLET, issuerRole: 'ADMIN',
      name: 'Write allowed', scopes: ['streams:read', 'streams:write'],
    });

    const result = verifyOrgCredential(secret, ORG_A, NETWORK, {
      requiredScopes: ['streams:write'],
    });
    expect(result.ok).toBe(true);
  });

  it('rejects a malformed secret', () => {
    const result = verifyOrgCredential('not-a-valid-secret', ORG_A, NETWORK);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.code).toBe('CREDENTIAL_INVALID');
  });

  it('records last-used timestamp after successful verification', () => {
    const { secret, credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Last used', scopes: ['streams:read'],
    });

    expect(credential.lastUsedAt).toBeNull();

    verifyOrgCredential(secret, ORG_A, NETWORK);

    const updated = getOrgCredential(credential.id, ORG_A, NETWORK);
    expect(updated?.lastUsedAt).not.toBeNull();
  });
});

// ─── Revocation ───────────────────────────────────────────────────────────────

describe('revokeOrgCredential', () => {
  it('revokes a credential immediately', () => {
    const { credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'To revoke', scopes: ['streams:read'],
    });

    const result = revokeOrgCredential({
      credentialId: credential.id,
      organizationId: ORG_A,
      network: NETWORK,
      revokedBy: OWNER_WALLET,
      reason: 'key-leaked',
    });

    expect(result.revoked).toBe(true);
    expect(result.alreadyRevoked).toBe(false);
    expect(result.credential.status).toBe('revoked');
    expect(result.credential.revokedBy).toBe(OWNER_WALLET);
    expect(result.credential.revokedReason).toBe('key-leaked');
  });

  it('is idempotent for already-revoked credentials', () => {
    const { credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Already revoked', scopes: ['streams:read'],
    });

    revokeOrgCredential({ credentialId: credential.id, organizationId: ORG_A, network: NETWORK, revokedBy: OWNER_WALLET });
    const second = revokeOrgCredential({ credentialId: credential.id, organizationId: ORG_A, network: NETWORK, revokedBy: OWNER_WALLET });

    expect(second.alreadyRevoked).toBe(true);
  });

  it('throws 404 for a cross-org revocation attempt', () => {
    const { credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Org A cred', scopes: ['streams:read'],
    });

    expect(() =>
      revokeOrgCredential({
        credentialId: credential.id,
        organizationId: ORG_B,
        network: NETWORK,
        revokedBy: OWNER_WALLET,
      }),
    ).toThrow(OrgCredentialError);
  });
});

// ─── Audit log ────────────────────────────────────────────────────────────────

describe('listOrgCredentialAuditEvents', () => {
  it('records creation and revocation events', () => {
    const { credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Audit test', scopes: ['streams:read'],
    });

    revokeOrgCredential({ credentialId: credential.id, organizationId: ORG_A, network: NETWORK, revokedBy: OWNER_WALLET });

    const events = listOrgCredentialAuditEvents(ORG_A, NETWORK, { credentialId: credential.id });
    const actions = events.map((e) => e.action);
    expect(actions).toContain('org_credential.created');
    expect(actions).toContain('org_credential.revoked');
  });

  it('records scope denial events', () => {
    const { secret, credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: MEMBER_WALLET, issuerRole: 'MEMBER',
      name: 'Scope deny test', scopes: ['streams:read'],
    });

    verifyOrgCredential(secret, ORG_A, NETWORK, { requiredScopes: ['streams:write'] });

    const events = listOrgCredentialAuditEvents(ORG_A, NETWORK, { credentialId: credential.id });
    const denials = events.filter((e) => e.action === 'org_credential.scope_denied');
    expect(denials).toHaveLength(1);
  });

  it('throws 404 for credential belonging to a different org', () => {
    const { credential } = createOrgCredential({
      organizationId: ORG_A, network: NETWORK, issuedBy: OWNER_WALLET, issuerRole: 'OWNER',
      name: 'Org A cred', scopes: ['streams:read'],
    });

    expect(() =>
      listOrgCredentialAuditEvents(ORG_B, NETWORK, { credentialId: credential.id }),
    ).toThrow(OrgCredentialError);
  });
});

// ─── Role scope ceiling ───────────────────────────────────────────────────────

describe('ORG_ROLE_SCOPE_CEILING', () => {
  it('MEMBER ceiling contains only read scopes', () => {
    const memberCeiling = ORG_ROLE_SCOPE_CEILING.MEMBER;
    for (const scope of memberCeiling) {
      expect(scope).toMatch(/:read$/);
    }
  });

  it('ADMIN ceiling contains all scopes', () => {
    expect(ORG_ROLE_SCOPE_CEILING.ADMIN.size).toBeGreaterThan(
      ORG_ROLE_SCOPE_CEILING.MEMBER.size,
    );
  });

  it('OWNER ceiling contains all scopes', () => {
    expect(ORG_ROLE_SCOPE_CEILING.OWNER.size).toBeGreaterThanOrEqual(
      ORG_ROLE_SCOPE_CEILING.ADMIN.size,
    );
  });
});
