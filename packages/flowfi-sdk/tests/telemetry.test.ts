import { describe, expect, it } from 'vitest';
import {
  REDACTED_VALUE,
  redactSensitiveData,
  withRequestTelemetry,
  type TelemetryErrorEvent,
  type TelemetryRequestContext,
  type TelemetrySuccessEvent,
} from '../src/telemetry.js';

const FAKE_SECRET = 'SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

describe('request-scoped telemetry with redaction', () => {
  it('redacts sensitive object keys and inline Stellar secret seeds', () => {
    const redacted = redactSensitiveData({
      headers: {
        Authorization: 'Bearer super-secret',
        'X-API-Key': 'key-123',
        Accept: 'application/json',
      },
      note: `leaked ${FAKE_SECRET}`,
    }) as Record<string, unknown>;

    const headers = redacted.headers as Record<string, unknown>;
    expect(headers.Authorization).toBe(REDACTED_VALUE);
    expect(headers['X-API-Key']).toBe(REDACTED_VALUE);
    expect(headers.Accept).toBe('application/json');
    expect(redacted.note).toBe(`leaked ${REDACTED_VALUE}`);
  });

  it('emits redacted start and success telemetry with duration', async () => {
    const starts: TelemetryRequestContext[] = [];
    const successes: TelemetrySuccessEvent[] = [];
    let tick = 1000;
    const now = () => {
      const current = tick;
      tick += 45;
      return current;
    };

    const res = await withRequestTelemetry(
      {
        requestId: 'req-1',
        operation: 'getStream',
        metadata: { apiKey: 'secret-val', streamId: '42' },
      },
      {
        onStart: (e) => starts.push(e),
        onSuccess: (e) => successes.push(e),
      },
      async () => ({ status: 200, ok: true }),
      now,
    );

    expect(res.ok).toBe(true);
    expect(starts[0]?.metadata).toEqual({ apiKey: REDACTED_VALUE, streamId: '42' });
    expect(successes[0]?.durationMs).toBe(45);
    expect(successes[0]?.status).toBe(200);
  });

  it('redacts secrets in error telemetry before rethrowing', async () => {
    const errors: TelemetryErrorEvent[] = [];
    await expect(
      withRequestTelemetry(
        { requestId: 'req-2', operation: 'submit' },
        { onError: (e) => errors.push(e) },
        async () => {
          throw new Error(`Signer failed for ${FAKE_SECRET}`);
        },
      ),
    ).rejects.toThrow();

    expect(errors[0]?.errorMessage).toBe(`Signer failed for ${REDACTED_VALUE}`);
  });
});
