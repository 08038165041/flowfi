import { describe, expect, it } from 'vitest';
import { classifyTransportError, FlowFiTransportError } from '../src/transport-errors.js';

describe('classifyTransportError', () => {
  it('classifies browser fetch TypeError as retryable NETWORK_UNREACHABLE', () => {
    const err = classifyTransportError(new TypeError('Failed to fetch'), 'browser');
    expect(err).toBeInstanceOf(FlowFiTransportError);
    expect(err.code).toBe('NETWORK_UNREACHABLE');
    expect(err.retryable).toBe(true);
    expect(err.runtime).toBe('browser');
  });

  it('classifies Node ECONNREFUSED and ETIMEDOUT consistently', () => {
    const connErr = classifyTransportError({ message: 'connect failed', code: 'ECONNREFUSED' }, 'node');
    expect(connErr.code).toBe('NETWORK_UNREACHABLE');
    expect(connErr.retryable).toBe(true);

    const timeoutErr = classifyTransportError({ message: 'socket hung up', code: 'ETIMEDOUT' }, 'node');
    expect(timeoutErr.code).toBe('TIMEOUT');
    expect(timeoutErr.retryable).toBe(true);
  });

  it('classifies HTTP 429, 5xx, and 4xx status errors with exact retryability', () => {
    expect(classifyTransportError({ status: 429, message: 'Too Many Requests' }).code).toBe('RATE_LIMITED');
    expect(classifyTransportError({ status: 503, message: 'Unavailable' }).retryable).toBe(true);

    const clientErr = classifyTransportError({ status: 400, message: 'Bad Request' });
    expect(clientErr.code).toBe('CLIENT_ERROR');
    expect(clientErr.retryable).toBe(false);
  });

  it('classifies AbortError as non-retryable ABORTED', () => {
    const abortErr = Object.assign(new Error('Request aborted'), { name: 'AbortError' });
    const normalized = classifyTransportError(abortErr);
    expect(normalized.code).toBe('ABORTED');
    expect(normalized.retryable).toBe(false);
  });
});
