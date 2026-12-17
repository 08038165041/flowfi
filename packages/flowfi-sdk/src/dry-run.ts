/**
 * Explicit dry-run API that cannot sign or submit transactions.
 *
 * Guarantees at both the TypeScript type boundary and runtime that no signer
 * is invoked and no signed transaction envelope is submitted to the network.
 */

export type DryRunOperation = 'create_stream' | 'top_up' | 'withdraw' | 'cancel_stream' | 'close_stream';

export interface DryRunSimulationEstimate {
  estimatedFeeStroops: bigint;
  cpuInstructions?: number;
  readBytes?: number;
  writeBytes?: number;
  warnings?: string[];
}

export type DryRunSimulator<TPayload> = (
  operation: DryRunOperation,
  payload: Readonly<TPayload>,
) => Promise<DryRunSimulationEstimate> | DryRunSimulationEstimate;

export interface DryRunResult<TPayload> {
  readonly operation: DryRunOperation;
  readonly signed: false;
  readonly submitted: false;
  readonly valid: boolean;
  readonly payload: Readonly<TPayload>;
  readonly estimate: DryRunSimulationEstimate | null;
  readonly warnings: readonly string[];
  readonly error?: string;
}

export class DryRunSubmissionForbiddenError extends Error {
  readonly code = 'DRY_RUN_SUBMISSION_FORBIDDEN' as const;

  constructor(message = 'DryRunClient cannot sign or submit transactions.') {
    super(message);
    this.name = 'DryRunSubmissionForbiddenError';
  }
}

function assertNoSigningOrSubmissionFields(payload: unknown): void {
  if (!payload || typeof payload !== 'object') return;
  const record = payload as Record<string, unknown>;
  const forbiddenKeys = ['signedXdr', 'signedEnvelope', 'signer', 'secretKey', 'submit'];
  for (const key of forbiddenKeys) {
    if (key in record && record[key] !== undefined) {
      throw new DryRunSubmissionForbiddenError(
        `Dry-run payload must not contain signing/submission property "${key}".`,
      );
    }
  }
}

export class DryRunClient<TPayload extends Record<string, unknown> = Record<string, unknown>> {
  constructor(private readonly simulator: DryRunSimulator<TPayload>) {}

  async execute(operation: DryRunOperation, payload: TPayload): Promise<DryRunResult<TPayload>> {
    assertNoSigningOrSubmissionFields(payload);
    const frozenPayload = Object.freeze({ ...payload });
    try {
      const estimate = await this.simulator(operation, frozenPayload);
      return Object.freeze({
        operation,
        signed: false as const,
        submitted: false as const,
        valid: true,
        payload: frozenPayload,
        estimate,
        warnings: Object.freeze([...(estimate.warnings ?? [])]),
      });
    } catch (err) {
      return Object.freeze({
        operation,
        signed: false as const,
        submitted: false as const,
        valid: false,
        payload: frozenPayload,
        estimate: null,
        warnings: Object.freeze([]),
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  /** Explicitly forbidden on dry-run clients. */
  submitSignedTransaction(): never {
    throw new DryRunSubmissionForbiddenError();
  }
}
