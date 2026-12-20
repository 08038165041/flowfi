/**
 * Organization-scoped API credential service (issue #445).
 *
 * Extends wallet-scoped API credentials with:
 *   - An explicit capability set that is a subset of the requested scopes.
 *   - Organization and network scope binding; credentials issued for org A on
 *     testnet cannot be presented against org B or mainnet.
 *   - Expiry, revocation, and last-used timestamps, with server-enforced TTL.
 *   - Privilege escalation denial: a credential can never carry a scope the
 *     issuing wallet does not hold, and cannot grant org-admin access.
 *
 * Security invariants:
 *   - Secrets are generated with 256 bits of CSPRNG entropy and returned ONCE.
 *   - Only a salted SHA-256 digest is stored; plaintext secrets are never
 *     persisted or logged.
 *   - Cross-org and cross-network lookup always return 404 — never 403 — to
 *     avoid confirming the existence of a credential owned by another org.
 *   - Org credentials cannot create, inspect, rotate, or revoke other
 *     credentials (requires a wallet-signed session).
 */

import * as crypto from 'node:crypto';
import type { OrganizationRole } from '../middleware/organization.js';
import type { ApiCredentialScope } from './api-credential.service.js';
import { API_CREDENTIAL_SCOPES } from './api-credential.service.js';

// ─── Constants ────────────────────────────────────────────────────────────────

export const ORG_CREDENTIAL_MAX_TTL_SECONDS = 365 * 24 * 60 * 60; // 365 days
export const ORG_CREDENTIAL_MIN_TTL_SECONDS = 60; // 1 minute
export const ORG_CREDENTIAL_DEFAULT_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const ORG_CREDENTIAL_MAX_PER_ORG = 50;
export const ORG_CREDENTIAL_MAX_NAME_LENGTH = 100;

/**
 * Scopes that org credentials may carry. Admin-escalation scopes like
 * `exports:write` are allowed only when the issuing wallet holds OWNER or
 * ADMIN role. The subset that any credential may actually receive is further
 * constrained by `ORG_ROLE_SCOPE_CEILING`.
 */
const ORG_CREDENTIAL_SCOPE_SET = new Set<string>(API_CREDENTIAL_SCOPES);

/**
 * Maximum scope set a credential may be issued with per role. MEMBER
 * credentials are read-only across all resource types.
 */
export const ORG_ROLE_SCOPE_CEILING: Record<OrganizationRole, Set<ApiCredentialScope>> = {
  OWNER: new Set(API_CREDENTIAL_SCOPES),
  ADMIN: new Set(API_CREDENTIAL_SCOPES),
  MEMBER: new Set([
    'streams:read',
    'events:read',
    'webhooks:read',
    'exports:read',
  ] satisfies ApiCredentialScope[]),
};

// ─── Types ────────────────────────────────────────────────────────────────────

export type OrgCredentialStatus = 'active' | 'revoked' | 'expired';

export interface OrgCredentialRecord {
  id: string;
  organizationId: string;
  network: string;
  /** Wallet that issued this credential. */
  issuedBy: string;
  /** Display name for the integration. */
  name: string;
  /** Stable public prefix safe to log and display. */
  keyPrefix: string;
  secretSalt: string;
  secretHash: string;
  /** Capability subset granted to this credential. */
  scopes: ApiCredentialScope[];
  createdAt: number;
  expiresAt: number;
  lastUsedAt: number | null;
  revokedAt: number | null;
  revokedBy: string | null;
  revokedReason: string | null;
}

/** Non-secret public projection of an `OrgCredentialRecord`. */
export interface OrgCredentialSummary {
  id: string;
  organizationId: string;
  network: string;
  issuedBy: string;
  name: string;
  keyPrefix: string;
  scopes: ApiCredentialScope[];
  status: OrgCredentialStatus;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
  revokedReason: string | null;
}

export interface OrgCredentialAuditEntry {
  id: string;
  action:
    | 'org_credential.created'
    | 'org_credential.revoked'
    | 'org_credential.auth_succeeded'
    | 'org_credential.auth_failed'
    | 'org_credential.scope_denied';
  credentialId: string | null;
  keyPrefix: string | null;
  organizationId: string;
  network: string;
  actor: string | null;
  outcome: 'success' | 'failure';
  reason: string | null;
  scopes: ApiCredentialScope[];
  requestId: string | null;
  ip: string | null;
  userAgent: string | null;
  timestamp: string;
}

export class OrgCredentialError extends Error {
  readonly status: number;
  readonly code: string;
  readonly recoveryHint: string;

  constructor(status: number, code: string, message: string, recoveryHint: string) {
    super(message);
    this.name = 'OrgCredentialError';
    this.status = status;
    this.code = code;
    this.recoveryHint = recoveryHint;
  }
}

// ─── In-memory store (matches wallet credential service pattern) ──────────────

class InMemoryOrgCredentialStore {
  private readonly byId = new Map<string, OrgCredentialRecord>();
  private readonly idByPrefix = new Map<string, string>();

  save(record: OrgCredentialRecord): void {
    const copy: OrgCredentialRecord = { ...record, scopes: [...record.scopes] };
    this.byId.set(copy.id, copy);
    this.idByPrefix.set(copy.keyPrefix, copy.id);
  }

  findById(id: string): OrgCredentialRecord | undefined {
    const r = this.byId.get(id);
    return r ? { ...r, scopes: [...r.scopes] } : undefined;
  }

  findByKeyPrefix(prefix: string): OrgCredentialRecord | undefined {
    const id = this.idByPrefix.get(prefix);
    if (!id) return undefined;
    return this.findById(id);
  }

  listByOrg(organizationId: string, network: string): OrgCredentialRecord[] {
    const out: OrgCredentialRecord[] = [];
    for (const r of this.byId.values()) {
      if (r.organizationId === organizationId && r.network === network) {
        out.push({ ...r, scopes: [...r.scopes] });
      }
    }
    return out.sort((a, b) => b.createdAt - a.createdAt);
  }

  clear(): void {
    this.byId.clear();
    this.idByPrefix.clear();
  }
}

let store = new InMemoryOrgCredentialStore();
const auditLog: OrgCredentialAuditEntry[] = [];
const MAX_AUDIT_ENTRIES = 2000;
const ORG_KEY_PREFIX = 'ffok_';

// ─── Helpers ──────────────────────────────────────────────────────────────────

function hashSecret(salt: string, raw: string): string {
  return crypto.createHash('sha256').update(`${salt}:${raw}`).digest('hex');
}

function timingSafeVerify(salt: string, raw: string, stored: string): boolean {
  const actual = Buffer.from(hashSecret(salt, raw), 'utf8');
  const expected = Buffer.from(stored, 'utf8');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function generateSecret(network: string): { keyPrefix: string; secret: string } {
  const tag = network === 'mainnet' ? 'live' : 'test';
  const pubId = crypto.randomBytes(4).toString('hex');
  const body = crypto.randomBytes(32).toString('base64url');
  const keyPrefix = `${ORG_KEY_PREFIX}${tag}_${pubId}`;
  return { keyPrefix, secret: `${keyPrefix}_${body}` };
}

function computeStatus(record: OrgCredentialRecord, now: number): OrgCredentialStatus {
  if (record.revokedAt !== null) return 'revoked';
  if (now >= record.expiresAt) return 'expired';
  return 'active';
}

function toSummary(record: OrgCredentialRecord, now: number): OrgCredentialSummary {
  return {
    id: record.id,
    organizationId: record.organizationId,
    network: record.network,
    issuedBy: record.issuedBy,
    name: record.name,
    keyPrefix: record.keyPrefix,
    scopes: [...record.scopes],
    status: computeStatus(record, now),
    createdAt: new Date(record.createdAt).toISOString(),
    expiresAt: new Date(record.expiresAt).toISOString(),
    lastUsedAt: record.lastUsedAt !== null ? new Date(record.lastUsedAt).toISOString() : null,
    revokedAt: record.revokedAt !== null ? new Date(record.revokedAt).toISOString() : null,
    revokedBy: record.revokedBy,
    revokedReason: record.revokedReason,
  };
}

function appendAudit(entry: Omit<OrgCredentialAuditEntry, 'id'>): void {
  auditLog.push({ id: crypto.randomUUID(), ...entry });
  if (auditLog.length > MAX_AUDIT_ENTRIES) {
    auditLog.splice(0, auditLog.length - MAX_AUDIT_ENTRIES);
  }
}

// ─── Validation ───────────────────────────────────────────────────────────────

function validateName(raw: unknown): string {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new OrgCredentialError(
      400,
      'INVALID_CREDENTIAL_NAME',
      'name must be a non-empty string',
      `Provide a name up to ${ORG_CREDENTIAL_MAX_NAME_LENGTH} characters.`,
    );
  }
  const trimmed = raw.trim();
  if (trimmed.length > ORG_CREDENTIAL_MAX_NAME_LENGTH) {
    throw new OrgCredentialError(
      400,
      'INVALID_CREDENTIAL_NAME',
      `name must be at most ${ORG_CREDENTIAL_MAX_NAME_LENGTH} characters`,
      `Shorten the name to ${ORG_CREDENTIAL_MAX_NAME_LENGTH} characters or fewer.`,
    );
  }
  return trimmed;
}

function validateScopes(
  raw: unknown,
  issuerRole: OrganizationRole,
): ApiCredentialScope[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new OrgCredentialError(
      400,
      'INVALID_SCOPES',
      `scopes must be a non-empty array chosen from: ${API_CREDENTIAL_SCOPES.join(', ')}`,
      `Specify at least one valid scope from: ${API_CREDENTIAL_SCOPES.join(', ')}.`,
    );
  }

  const ceiling = ORG_ROLE_SCOPE_CEILING[issuerRole];
  const invalid: unknown[] = [];
  const disallowed: string[] = [];
  const normalized: ApiCredentialScope[] = [];

  for (const item of raw) {
    if (typeof item !== 'string') {
      invalid.push(item);
      continue;
    }
    const candidate = item.trim().toLowerCase();
    if (!ORG_CREDENTIAL_SCOPE_SET.has(candidate)) {
      invalid.push(item);
      continue;
    }
    const scope = candidate as ApiCredentialScope;
    if (!ceiling.has(scope)) {
      disallowed.push(candidate);
      continue;
    }
    normalized.push(scope);
  }

  if (invalid.length > 0) {
    throw new OrgCredentialError(
      400,
      'INVALID_SCOPES',
      `Unknown scope(s): ${invalid.join(', ')}. Allowed: ${API_CREDENTIAL_SCOPES.join(', ')}`,
      `Remove unknown scopes and use only: ${API_CREDENTIAL_SCOPES.join(', ')}.`,
    );
  }

  if (disallowed.length > 0) {
    throw new OrgCredentialError(
      403,
      'SCOPE_ESCALATION',
      `Role "${issuerRole}" cannot grant scope(s): ${disallowed.join(', ')}`,
      `A "${issuerRole}" credential cannot carry write or admin scopes. ` +
        `Allowed scopes for your role: ${[...ceiling].join(', ')}.`,
    );
  }

  if (normalized.length === 0) {
    throw new OrgCredentialError(
      400,
      'INVALID_SCOPES',
      'No valid scopes after filtering',
      `Specify at least one valid scope from: ${API_CREDENTIAL_SCOPES.join(', ')}.`,
    );
  }

  const unique = Array.from(new Set(normalized));
  unique.sort(
    (a, b) => API_CREDENTIAL_SCOPES.indexOf(a) - API_CREDENTIAL_SCOPES.indexOf(b),
  );
  return unique;
}

function validateTtl(raw: unknown): number {
  if (raw === undefined || raw === null) return ORG_CREDENTIAL_DEFAULT_TTL_SECONDS;
  if (
    typeof raw !== 'number' ||
    !Number.isInteger(raw) ||
    raw < ORG_CREDENTIAL_MIN_TTL_SECONDS ||
    raw > ORG_CREDENTIAL_MAX_TTL_SECONDS
  ) {
    throw new OrgCredentialError(
      400,
      'INVALID_EXPIRY',
      `expiresInSeconds must be an integer between ${ORG_CREDENTIAL_MIN_TTL_SECONDS} and ${ORG_CREDENTIAL_MAX_TTL_SECONDS}`,
      `Choose a TTL between ${ORG_CREDENTIAL_MIN_TTL_SECONDS}s and ${ORG_CREDENTIAL_MAX_TTL_SECONDS}s.`,
    );
  }
  return raw;
}

// ─── Public API ───────────────────────────────────────────────────────────────

export interface CreateOrgCredentialInput {
  organizationId: string;
  network: string;
  issuedBy: string;
  issuerRole: OrganizationRole;
  name: unknown;
  scopes: unknown;
  expiresInSeconds?: unknown;
  now?: number;
  requestId?: string;
  ip?: string;
  userAgent?: string;
}

export interface CreateOrgCredentialResult {
  credential: OrgCredentialSummary;
  /** One-time plaintext secret. Never stored or returned again. */
  secret: string;
  warning: string;
}

/**
 * Issue a new org-scoped credential. The issuing wallet's role determines the
 * maximum scope set the credential may carry (privilege-escalation guard).
 */
export function createOrgCredential(
  input: CreateOrgCredentialInput,
): CreateOrgCredentialResult {
  const now = input.now ?? Date.now();

  const name = validateName(input.name);
  const scopes = validateScopes(input.scopes, input.issuerRole);
  const ttl = validateTtl(input.expiresInSeconds);

  const existing = store.listByOrg(input.organizationId, input.network);
  const activeCount = existing.filter(
    (r) => computeStatus(r, now) === 'active',
  ).length;
  if (activeCount >= ORG_CREDENTIAL_MAX_PER_ORG) {
    throw new OrgCredentialError(
      409,
      'CREDENTIAL_LIMIT_EXCEEDED',
      `Organization has reached the maximum of ${ORG_CREDENTIAL_MAX_PER_ORG} active credentials`,
      'Revoke unused credentials before creating a new one.',
    );
  }

  const { keyPrefix, secret } = generateSecret(input.network);
  const secretSalt = crypto.randomBytes(32).toString('hex');
  const secretHash = hashSecret(secretSalt, secret);

  const record: OrgCredentialRecord = {
    id: crypto.randomUUID(),
    organizationId: input.organizationId,
    network: input.network,
    issuedBy: input.issuedBy,
    name,
    keyPrefix,
    secretSalt,
    secretHash,
    scopes,
    createdAt: now,
    expiresAt: now + ttl * 1000,
    lastUsedAt: null,
    revokedAt: null,
    revokedBy: null,
    revokedReason: null,
  };

  store.save(record);

  appendAudit({
    action: 'org_credential.created',
    credentialId: record.id,
    keyPrefix: record.keyPrefix,
    organizationId: record.organizationId,
    network: record.network,
    actor: input.issuedBy,
    outcome: 'success',
    reason: null,
    scopes: record.scopes,
    requestId: input.requestId ?? null,
    ip: input.ip ?? null,
    userAgent: input.userAgent ?? null,
    timestamp: new Date(now).toISOString(),
  });

  return {
    credential: toSummary(record, now),
    secret,
    warning: 'Store this secret now. It will not be shown again.',
  };
}

/**
 * List non-secret metadata for all credentials issued to an organization.
 */
export function listOrgCredentials(
  organizationId: string,
  network: string,
  options: { includeInactive?: boolean; now?: number } = {},
): OrgCredentialSummary[] {
  const now = options.now ?? Date.now();
  const records = store.listByOrg(organizationId, network);
  const all = records.map((r) => toSummary(r, now));
  if (options.includeInactive === false) {
    return all.filter((s) => s.status === 'active');
  }
  return all;
}

/**
 * Fetch a single credential by ID, scoped to the given org+network.
 * Returns null for unknown IDs or cross-org/cross-network lookups (no 403 leak).
 */
export function getOrgCredential(
  credentialId: string,
  organizationId: string,
  network: string,
  now = Date.now(),
): OrgCredentialSummary | null {
  const record = store.findById(credentialId);
  if (
    !record ||
    record.organizationId !== organizationId ||
    record.network !== network
  ) {
    return null;
  }
  return toSummary(record, now);
}

export interface RevokeOrgCredentialInput {
  credentialId: string;
  organizationId: string;
  network: string;
  revokedBy: string;
  reason?: string;
  now?: number;
  requestId?: string;
  ip?: string;
  userAgent?: string;
}

export interface RevokeOrgCredentialResult {
  credential: OrgCredentialSummary;
  revoked: boolean;
  alreadyRevoked: boolean;
}

/**
 * Immediately revoke an org credential. Idempotent for already-revoked
 * credentials within the same org+network scope.
 */
export function revokeOrgCredential(
  input: RevokeOrgCredentialInput,
): RevokeOrgCredentialResult {
  const now = input.now ?? Date.now();

  const record = store.findById(input.credentialId);
  if (
    !record ||
    record.organizationId !== input.organizationId ||
    record.network !== input.network
  ) {
    throw new OrgCredentialError(
      404,
      'CREDENTIAL_NOT_FOUND',
      'Organization credential not found',
      'Verify the credential ID and ensure you are authenticated with the owning organization.',
    );
  }

  if (record.revokedAt !== null) {
    return { credential: toSummary(record, now), revoked: true, alreadyRevoked: true };
  }

  const updated: OrgCredentialRecord = {
    ...record,
    revokedAt: now,
    revokedBy: input.revokedBy,
    revokedReason: input.reason?.trim() || 'manual_revocation',
  };
  store.save(updated);

  appendAudit({
    action: 'org_credential.revoked',
    credentialId: updated.id,
    keyPrefix: updated.keyPrefix,
    organizationId: updated.organizationId,
    network: updated.network,
    actor: input.revokedBy,
    outcome: 'success',
    reason: updated.revokedReason,
    scopes: updated.scopes,
    requestId: input.requestId ?? null,
    ip: input.ip ?? null,
    userAgent: input.userAgent ?? null,
    timestamp: new Date(now).toISOString(),
  });

  return { credential: toSummary(updated, now), revoked: true, alreadyRevoked: false };
}

export type VerifyOrgCredentialResult =
  | { ok: true; credentialId: string; organizationId: string; network: string; scopes: ApiCredentialScope[]; expiresAt: string }
  | { ok: false; status: 401 | 403; code: string; message: string; recoveryHint: string };

/**
 * Verify a presented org credential secret against the given org+network
 * scope and optional required capability set.
 */
export function verifyOrgCredential(
  rawSecret: string,
  expectedOrgId: string,
  expectedNetwork: string,
  options: { requiredScopes?: readonly ApiCredentialScope[]; now?: number; requestId?: string; ip?: string; userAgent?: string } = {},
): VerifyOrgCredentialResult {
  const now = options.now ?? Date.now();

  // Key prefix is the substring up to and including the fourth underscore segment.
  const prefixMatch = /^(ffok_(?:live|test)_[a-f0-9]{8})_/.exec(rawSecret);
  if (!prefixMatch) {
    appendAudit({
      action: 'org_credential.auth_failed',
      credentialId: null,
      keyPrefix: null,
      organizationId: expectedOrgId,
      network: expectedNetwork,
      actor: null,
      outcome: 'failure',
      reason: 'invalid_format',
      scopes: [],
      requestId: options.requestId ?? null,
      ip: options.ip ?? null,
      userAgent: options.userAgent ?? null,
      timestamp: new Date(now).toISOString(),
    });
    return { ok: false, status: 401, code: 'CREDENTIAL_INVALID', message: 'Malformed org API credential', recoveryHint: 'Provide a valid credential issued via POST /v1/organizations/:id/credentials.' };
  }

  const keyPrefix = prefixMatch[1]!;
  const record = store.findByKeyPrefix(keyPrefix);

  if (!record || !timingSafeVerify(record.secretSalt, rawSecret, record.secretHash)) {
    appendAudit({
      action: 'org_credential.auth_failed',
      credentialId: record?.id ?? null,
      keyPrefix,
      organizationId: expectedOrgId,
      network: expectedNetwork,
      actor: null,
      outcome: 'failure',
      reason: record ? 'invalid_secret' : 'not_found',
      scopes: [],
      requestId: options.requestId ?? null,
      ip: options.ip ?? null,
      userAgent: options.userAgent ?? null,
      timestamp: new Date(now).toISOString(),
    });
    return { ok: false, status: 401, code: 'CREDENTIAL_INVALID', message: 'Invalid org API credential', recoveryHint: 'Check that the full secret was copied accurately.' };
  }

  if (record.organizationId !== expectedOrgId || record.network !== expectedNetwork) {
    appendAudit({
      action: 'org_credential.auth_failed',
      credentialId: record.id,
      keyPrefix: record.keyPrefix,
      organizationId: expectedOrgId,
      network: expectedNetwork,
      actor: record.issuedBy,
      outcome: 'failure',
      reason: 'org_or_network_mismatch',
      scopes: record.scopes,
      requestId: options.requestId ?? null,
      ip: options.ip ?? null,
      userAgent: options.userAgent ?? null,
      timestamp: new Date(now).toISOString(),
    });
    return { ok: false, status: 401, code: 'CREDENTIAL_ORG_MISMATCH', message: 'Credential is not scoped to this organization or network', recoveryHint: 'Create a credential for the target organization via POST /v1/organizations/:id/credentials.' };
  }

  if (record.revokedAt !== null) {
    appendAudit({ action: 'org_credential.auth_failed', credentialId: record.id, keyPrefix: record.keyPrefix, organizationId: record.organizationId, network: record.network, actor: record.issuedBy, outcome: 'failure', reason: 'revoked', scopes: record.scopes, requestId: options.requestId ?? null, ip: options.ip ?? null, userAgent: options.userAgent ?? null, timestamp: new Date(now).toISOString() });
    return { ok: false, status: 401, code: 'CREDENTIAL_REVOKED', message: 'Org credential has been revoked', recoveryHint: 'Create a new credential via POST /v1/organizations/:id/credentials.' };
  }

  if (now >= record.expiresAt) {
    appendAudit({ action: 'org_credential.auth_failed', credentialId: record.id, keyPrefix: record.keyPrefix, organizationId: record.organizationId, network: record.network, actor: record.issuedBy, outcome: 'failure', reason: 'expired', scopes: record.scopes, requestId: options.requestId ?? null, ip: options.ip ?? null, userAgent: options.userAgent ?? null, timestamp: new Date(now).toISOString() });
    return { ok: false, status: 401, code: 'CREDENTIAL_EXPIRED', message: 'Org credential has expired', recoveryHint: 'Create a new credential via POST /v1/organizations/:id/credentials.' };
  }

  const required = options.requiredScopes ?? [];
  if (required.length > 0) {
    const missing = required.filter((s) => !record.scopes.includes(s));
    if (missing.length > 0) {
      appendAudit({ action: 'org_credential.scope_denied', credentialId: record.id, keyPrefix: record.keyPrefix, organizationId: record.organizationId, network: record.network, actor: record.issuedBy, outcome: 'failure', reason: `insufficient_scope:${missing.join(',')}`, scopes: record.scopes, requestId: options.requestId ?? null, ip: options.ip ?? null, userAgent: options.userAgent ?? null, timestamp: new Date(now).toISOString() });
      return { ok: false, status: 403, code: 'INSUFFICIENT_SCOPE', message: `Credential lacks required scope(s): ${missing.join(', ')}`, recoveryHint: `Create or update a credential with scope(s): ${missing.join(', ')}.` };
    }
  }

  // Record last-used timestamp.
  store.save({ ...record, lastUsedAt: now });

  appendAudit({ action: 'org_credential.auth_succeeded', credentialId: record.id, keyPrefix: record.keyPrefix, organizationId: record.organizationId, network: record.network, actor: record.issuedBy, outcome: 'success', reason: null, scopes: record.scopes, requestId: options.requestId ?? null, ip: options.ip ?? null, userAgent: options.userAgent ?? null, timestamp: new Date(now).toISOString() });

  return {
    ok: true,
    credentialId: record.id,
    organizationId: record.organizationId,
    network: record.network,
    scopes: [...record.scopes],
    expiresAt: new Date(record.expiresAt).toISOString(),
  };
}

/**
 * List audit entries for credentials in a given organization.
 */
export function listOrgCredentialAuditEvents(
  organizationId: string,
  network: string,
  options: { credentialId?: string; limit?: number } = {},
): OrgCredentialAuditEntry[] {
  if (options.credentialId !== undefined) {
    const record = store.findById(options.credentialId);
    if (!record || record.organizationId !== organizationId || record.network !== network) {
      throw new OrgCredentialError(
        404,
        'CREDENTIAL_NOT_FOUND',
        'Organization credential not found',
        'Verify the credential ID belongs to this organization.',
      );
    }
  }

  const limit = Math.min(Math.max(1, options.limit ?? 50), 200);
  const matching = auditLog.filter((e) => {
    if (e.organizationId !== organizationId || e.network !== network) return false;
    if (options.credentialId !== undefined && e.credentialId !== options.credentialId) return false;
    return true;
  });
  return matching.slice(-limit).reverse();
}

export const __orgCredentialTestUtils = {
  clearAll(): void {
    store.clear();
    auditLog.length = 0;
  },
  getRawRecord(id: string): OrgCredentialRecord | undefined {
    return store.findById(id);
  },
  getAllAuditEvents(): OrgCredentialAuditEntry[] {
    return auditLog.map((e) => ({ ...e, scopes: [...e.scopes] }));
  },
  resetStore(): void {
    store = new InMemoryOrgCredentialStore();
    auditLog.length = 0;
  },
};
