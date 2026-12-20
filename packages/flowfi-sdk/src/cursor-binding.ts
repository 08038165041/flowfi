/**
 * Event consumer cursor ownership and network-binding validation.
 *
 * Ensures a persisted `lastEventId` cursor cannot be replayed across a
 * different consumer identity, Stellar network passphrase, or contract ID.
 */

export interface BoundEventCursor {
  readonly lastEventId: string;
  readonly consumerId: string;
  readonly networkPassphrase: string;
  readonly contractId: string;
  readonly updatedAt: number;
}

export interface CursorBindingExpectation {
  consumerId: string;
  networkPassphrase: string;
  contractId: string;
}

export type CursorValidationCode =
  | 'OK'
  | 'INVALID_CURSOR'
  | 'CONSUMER_MISMATCH'
  | 'NETWORK_MISMATCH'
  | 'CONTRACT_MISMATCH';

export interface CursorValidationResult {
  valid: boolean;
  code: CursorValidationCode;
  message: string;
}

export function createBoundCursor(
  lastEventId: string,
  binding: CursorBindingExpectation,
  updatedAt = Date.now(),
): BoundEventCursor {
  if (!lastEventId.trim()) {
    throw new Error('BoundEventCursor requires a non-empty lastEventId');
  }
  if (!binding.consumerId.trim()) {
    throw new Error('BoundEventCursor requires a non-empty consumerId');
  }
  if (!binding.networkPassphrase.trim()) {
    throw new Error('BoundEventCursor requires a non-empty networkPassphrase');
  }
  if (!binding.contractId.trim()) {
    throw new Error('BoundEventCursor requires a non-empty contractId');
  }
  return Object.freeze({
    lastEventId: lastEventId.trim(),
    consumerId: binding.consumerId.trim(),
    networkPassphrase: binding.networkPassphrase.trim(),
    contractId: binding.contractId.trim(),
    updatedAt,
  });
}

export function validateBoundCursor(
  cursor: unknown,
  expected: CursorBindingExpectation,
): CursorValidationResult {
  if (!cursor || typeof cursor !== 'object') {
    return { valid: false, code: 'INVALID_CURSOR', message: 'Cursor must be a non-null object.' };
  }
  const c = cursor as Partial<BoundEventCursor>;
  if (
    typeof c.lastEventId !== 'string' ||
    !c.lastEventId.trim() ||
    typeof c.consumerId !== 'string' ||
    typeof c.networkPassphrase !== 'string' ||
    typeof c.contractId !== 'string'
  ) {
    return {
      valid: false,
      code: 'INVALID_CURSOR',
      message: 'Cursor is missing required binding fields.',
    };
  }
  if (c.consumerId !== expected.consumerId) {
    return {
      valid: false,
      code: 'CONSUMER_MISMATCH',
      message: `Cursor belongs to consumer "${c.consumerId}", expected "${expected.consumerId}".`,
    };
  }
  if (c.networkPassphrase !== expected.networkPassphrase) {
    return {
      valid: false,
      code: 'NETWORK_MISMATCH',
      message: 'Cursor network passphrase does not match the active client network.',
    };
  }
  if (c.contractId !== expected.contractId) {
    return {
      valid: false,
      code: 'CONTRACT_MISMATCH',
      message: `Cursor contract "${c.contractId}" does not match expected "${expected.contractId}".`,
    };
  }
  return { valid: true, code: 'OK', message: 'Cursor ownership and network binding verified.' };
}

export function assertBoundCursor(
  cursor: unknown,
  expected: CursorBindingExpectation,
): BoundEventCursor {
  const result = validateBoundCursor(cursor, expected);
  if (!result.valid) {
    throw new Error(`Invalid event cursor (${result.code}): ${result.message}`);
  }
  return cursor as BoundEventCursor;
}
