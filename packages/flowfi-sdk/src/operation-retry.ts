/**
 * Operation-aware retry policy across REST and Soroban RPC calls.
 *
 * Reads and Soroban simulations are safely retryable on transient errors;
 * REST writes are retried only when carrying an idempotency key; signed
 * transaction submissions fail fast on ambiguous transport errors unless the
 * error explicitly proves the ledger never accepted the transaction.
 */

import { isRetryableError } from './retry.js';

export type RetryTransportKind = 'rest' | 'soroban_rpc';

export type RetryOperationKind = 'read' | 'simulate' | 'write_idempotent' | 'submit_tx';

export interface OperationRetryContext {
  transport: RetryTransportKind;
  operation: RetryOperationKind;
  attempt: number;
  maxRetries: number;
  hasIdempotencyKey?: boolean;
}

export interface OperationRetryDecision {
  shouldRetry: boolean;
  reason: string;
}

export interface OperationRetryOptions {
  transport: RetryTransportKind;
  operation: RetryOperationKind;
  hasIdempotencyKey?: boolean;
  maxRetries?: number;
  baseDelayMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

export function evaluateOperationRetry(
  error: unknown,
  ctx: OperationRetryContext,
): OperationRetryDecision {
  if (ctx.attempt >= ctx.maxRetries) {
    return { shouldRetry: false, reason: 'Retry budget exhausted.' };
  }

  if (!isRetryableError(error)) {
    return { shouldRetry: false, reason: 'Underlying error is non-retryable.' };
  }

  if (ctx.operation === 'read' || ctx.operation === 'simulate') {
    return {
      shouldRetry: true,
      reason: `Idempotent ${ctx.transport} ${ctx.operation} can be retried safely.`,
    };
  }

  if (ctx.operation === 'write_idempotent') {
    if (!ctx.hasIdempotencyKey) {
      return {
        shouldRetry: false,
        reason: 'Write retry refused without an explicit idempotency key.',
      };
    }
    return {
      shouldRetry: true,
      reason: 'Idempotency-keyed write can be retried safely.',
    };
  }

  // submit_tx: never blindly retry ambiguous network errors after dispatch.
  const status =
    typeof error === 'object' && error !== null
      ? ((error as { status?: unknown; statusCode?: unknown }).status ??
        (error as { statusCode?: unknown }).statusCode)
      : undefined;

  if (status === 429 || status === 503) {
    return {
      shouldRetry: true,
      reason: `Soroban/REST rate-limit or unavailable response (${String(status)}) before acceptance.`,
    };
  }

  return {
    shouldRetry: false,
    reason: 'Ambiguous submit_tx failure must be reconciled by transaction hash before retrying.',
  };
}

export async function executeWithOperationRetry<T>(
  fn: () => Promise<T>,
  options: OperationRetryOptions,
): Promise<T> {
  const maxRetries = options.maxRetries ?? 3;
  const baseDelayMs = options.baseDelayMs ?? 200;
  const sleep =
    options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));

  let attempt = 0;
  while (true) {
    try {
      return await fn();
    } catch (error) {
      const decision = evaluateOperationRetry(error, {
        transport: options.transport,
        operation: options.operation,
        attempt,
        maxRetries,
        hasIdempotencyKey: options.hasIdempotencyKey,
      });
      if (!decision.shouldRetry) {
        throw error;
      }
      const delayMs = baseDelayMs * 2 ** attempt;
      attempt += 1;
      await sleep(delayMs);
    }
  }
}
