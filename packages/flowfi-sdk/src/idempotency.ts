/**
 * Stable idempotency metadata for retryable FlowFi API commands.
 *
 * Produces deterministic, key-order-independent payload fingerprints and
 * standard `Idempotency-Key` headers so retried commands remain safe across
 * browser and Node runtimes without external dependencies.
 */

export const IDEMPOTENCY_KEY_HEADER = 'Idempotency-Key' as const;

export interface CreateIdempotencyMetadataInput {
  command: string;
  payload: unknown;
  /** Optional caller-supplied idempotency key; derived deterministically when omitted. */
  key?: string;
  /** Optional tenant/account scope bound into the derived key. */
  scope?: string;
  /** Optional TTL in seconds for server-side replay windows. Defaults to 86400 (24h). */
  ttlSeconds?: number;
}

export interface IdempotencyMetadata {
  readonly headerName: typeof IDEMPOTENCY_KEY_HEADER;
  readonly key: string;
  readonly command: string;
  readonly fingerprint: string;
  readonly retrySafe: true;
  readonly ttlSeconds: number;
}

export function canonicalizeCommandPayload(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'bigint') return JSON.stringify(value.toString());
  if (typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeCommandPayload(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalizeCommandPayload(v)}`).join(',')}}`;
}

/** Deterministic 64-bit FNV-1a hex fingerprint usable in both browser and Node runtimes. */
export function computePayloadFingerprint(value: unknown): string {
  const canonical = canonicalizeCommandPayload(value);
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (let i = 0; i < canonical.length; i += 1) {
    hash ^= BigInt(canonical.charCodeAt(i));
    hash = (hash * prime) & mask;
  }
  return hash.toString(16).padStart(16, '0');
}

export function createIdempotencyMetadata(
  input: CreateIdempotencyMetadataInput,
): IdempotencyMetadata {
  const command = input.command.trim();
  if (!command) {
    throw new Error('Idempotency metadata requires a non-empty command name');
  }
  const fingerprint = computePayloadFingerprint({
    command,
    scope: input.scope ?? null,
    payload: input.payload,
  });
  const key = input.key?.trim() || `flowfi_${command.replace(/[^a-zA-Z0-9_-]/g, '_')}_${fingerprint}`;
  const ttlSeconds = input.ttlSeconds ?? 86_400;
  if (ttlSeconds <= 0) {
    throw new Error('Idempotency ttlSeconds must be positive');
  }

  return Object.freeze({
    headerName: IDEMPOTENCY_KEY_HEADER,
    key,
    command,
    fingerprint,
    retrySafe: true as const,
    ttlSeconds,
  });
}

export function buildIdempotencyHeaders(
  metadata: IdempotencyMetadata,
  existingHeaders: Record<string, string> = {},
): Record<string, string> {
  return {
    ...existingHeaders,
    [metadata.headerName]: metadata.key,
  };
}
