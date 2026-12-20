import { describe, expect, it } from 'vitest';
import {
  assertBoundCursor,
  createBoundCursor,
  validateBoundCursor,
} from '../src/cursor-binding.js';

const BINDING = {
  consumerId: 'payroll-worker-1',
  networkPassphrase: 'Test SDF Network ; September 2015',
  contractId: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4',
};

describe('cursor-binding', () => {
  it('validates a matching bound cursor', () => {
    const cursor = createBoundCursor('evt_100', BINDING, 1_700_000_000_000);
    const res = validateBoundCursor(cursor, BINDING);
    expect(res.valid).toBe(true);
    expect(res.code).toBe('OK');
    expect(assertBoundCursor(cursor, BINDING).lastEventId).toBe('evt_100');
  });

  it('rejects consumer ownership mismatch', () => {
    const cursor = createBoundCursor('evt_100', BINDING);
    const res = validateBoundCursor(cursor, { ...BINDING, consumerId: 'other-worker' });
    expect(res.valid).toBe(false);
    expect(res.code).toBe('CONSUMER_MISMATCH');
  });

  it('rejects cross-network cursor replay', () => {
    const cursor = createBoundCursor('evt_100', BINDING);
    const res = validateBoundCursor(cursor, {
      ...BINDING,
      networkPassphrase: 'Public Global Stellar Network ; September 2015',
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe('NETWORK_MISMATCH');
  });

  it('rejects contract ID mismatch', () => {
    const cursor = createBoundCursor('evt_100', BINDING);
    expect(() =>
      assertBoundCursor(cursor, { ...BINDING, contractId: 'CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBS22' }),
    ).toThrow(/CONTRACT_MISMATCH/);
  });
});
