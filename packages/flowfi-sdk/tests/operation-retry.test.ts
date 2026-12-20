import { describe, expect, it } from 'vitest';
import { evaluateOperationRetry, executeWithOperationRetry } from '../src/operation-retry.js';

describe('operation-aware retry policy', () => {
  it('retries transient errors for REST reads and Soroban simulations', () => {
    const decision = evaluateOperationRetry(
      { status: 503 },
      { transport: 'soroban_rpc', operation: 'simulate', attempt: 0, maxRetries: 3 },
    );
    expect(decision.shouldRetry).toBe(true);
  });

  it('refuses write retries when idempotency key is absent', () => {
    const decision = evaluateOperationRetry(
      { status: 502 },
      {
        transport: 'rest',
        operation: 'write_idempotent',
        attempt: 0,
        maxRetries: 3,
        hasIdempotencyKey: false,
      },
    );
    expect(decision.shouldRetry).toBe(false);
  });

  it('does not blindly retry ambiguous submit_tx network timeouts', () => {
    const decision = evaluateOperationRetry(new TypeError('fetch failed'), {
      transport: 'soroban_rpc',
      operation: 'submit_tx',
      attempt: 0,
      maxRetries: 3,
    });
    expect(decision.shouldRetry).toBe(false);
  });

  it('retries keyed writes and resolves when a subsequent attempt succeeds', async () => {
    let calls = 0;
    const delays: number[] = [];
    const result = await executeWithOperationRetry(
      async () => {
        calls += 1;
        if (calls < 2) throw { status: 503 };
        return 'ok';
      },
      {
        transport: 'rest',
        operation: 'write_idempotent',
        hasIdempotencyKey: true,
        baseDelayMs: 50,
        sleep: async (ms) => {
          delays.push(ms);
        },
      },
    );
    expect(result).toBe('ok');
    expect(calls).toBe(2);
    expect(delays).toEqual([50]);
  });
});
