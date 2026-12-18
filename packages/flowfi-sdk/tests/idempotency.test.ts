import { describe, expect, it } from 'vitest';
import {
  buildIdempotencyHeaders,
  canonicalizeCommandPayload,
  computePayloadFingerprint,
  createIdempotencyMetadata,
  IDEMPOTENCY_KEY_HEADER,
} from '../src/idempotency.js';

describe('stable idempotency metadata', () => {
  it('canonicalizes payloads independently of object key order and supports bigint', () => {
    const a = { recipient: 'GABC', amount: 1000n, duration: 3600 };
    const b = { duration: 3600, amount: 1000n, recipient: 'GABC' };

    expect(canonicalizeCommandPayload(a)).toBe(canonicalizeCommandPayload(b));
    expect(computePayloadFingerprint(a)).toBe(computePayloadFingerprint(b));
  });

  it('derives deterministic idempotency metadata and builds headers', () => {
    const meta1 = createIdempotencyMetadata({
      command: 'streams.create',
      scope: 'org-1',
      payload: { amount: 500n, asset: 'USDC' },
    });
    const meta2 = createIdempotencyMetadata({
      command: 'streams.create',
      scope: 'org-1',
      payload: { asset: 'USDC', amount: 500n },
    });

    expect(meta1.key).toBe(meta2.key);
    expect(meta1.fingerprint).toBe(meta2.fingerprint);
    expect(meta1.retrySafe).toBe(true);

    const headers = buildIdempotencyHeaders(meta1, { 'Content-Type': 'application/json' });
    expect(headers[IDEMPOTENCY_KEY_HEADER]).toBe(meta1.key);
    expect(headers['Content-Type']).toBe('application/json');
  });

  it('honors caller-supplied idempotency keys', () => {
    const meta = createIdempotencyMetadata({
      command: 'streams.topup',
      payload: { streamId: '9' },
      key: 'custom-key-001',
    });
    expect(meta.key).toBe('custom-key-001');
  });
});
