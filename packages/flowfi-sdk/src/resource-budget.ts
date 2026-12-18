/**
 * Explicit Soroban transaction resource-budget checks before wallet approval.
 *
 * Evaluates simulated fee stroops, CPU instructions, read bytes, and write
 * bytes against caller-specified ceilings before prompting a wallet signer.
 */

export interface TransactionResourceUsage {
  estimatedFeeStroops: bigint;
  cpuInstructions: number;
  readBytes: number;
  writeBytes: number;
}

export interface ResourceBudgetLimits {
  maxFeeStroops: bigint;
  maxCpuInstructions: number;
  maxReadBytes: number;
  maxWriteBytes: number;
  /** Fraction of any ceiling (0..1) above which a warning is emitted. Defaults to 0.8. */
  warningRatio?: number;
}

export interface ResourceBudgetFinding {
  metric: 'fee_stroops' | 'cpu_instructions' | 'read_bytes' | 'write_bytes';
  severity: 'blocker' | 'warning';
  actual: string;
  limit: string;
  message: string;
}

export interface ResourceBudgetEvaluation {
  readonly approvedForPrompt: boolean;
  readonly usage: Readonly<TransactionResourceUsage>;
  readonly limits: Readonly<ResourceBudgetLimits>;
  readonly findings: readonly ResourceBudgetFinding[];
}

export const DEFAULT_RESOURCE_BUDGET_LIMITS: Readonly<ResourceBudgetLimits> = Object.freeze({
  maxFeeStroops: 10_000_000n, // 1 XLM
  maxCpuInstructions: 100_000_000,
  maxReadBytes: 200_000,
  maxWriteBytes: 100_000,
  warningRatio: 0.8,
});

export class ResourceBudgetExceededError extends Error {
  readonly evaluation: ResourceBudgetEvaluation;

  constructor(evaluation: ResourceBudgetEvaluation) {
    const blockers = evaluation.findings
      .filter((f) => f.severity === 'blocker')
      .map((f) => f.message)
      .join('; ');
    super(`Transaction resource budget exceeded: ${blockers}`);
    this.name = 'ResourceBudgetExceededError';
    this.evaluation = evaluation;
  }
}

export function evaluateTransactionResourceBudget(
  usage: TransactionResourceUsage,
  overrides: Partial<ResourceBudgetLimits> = {},
): ResourceBudgetEvaluation {
  const limits: ResourceBudgetLimits = {
    ...DEFAULT_RESOURCE_BUDGET_LIMITS,
    ...overrides,
  };
  const warningRatio = limits.warningRatio ?? 0.8;
  const findings: ResourceBudgetFinding[] = [];

  if (usage.estimatedFeeStroops > limits.maxFeeStroops) {
    findings.push({
      metric: 'fee_stroops',
      severity: 'blocker',
      actual: usage.estimatedFeeStroops.toString(),
      limit: limits.maxFeeStroops.toString(),
      message: `Estimated fee (${usage.estimatedFeeStroops} stroops) exceeds ceiling (${limits.maxFeeStroops} stroops).`,
    });
  } else if (
    limits.maxFeeStroops > 0n &&
    Number(usage.estimatedFeeStroops) / Number(limits.maxFeeStroops) >= warningRatio
  ) {
    findings.push({
      metric: 'fee_stroops',
      severity: 'warning',
      actual: usage.estimatedFeeStroops.toString(),
      limit: limits.maxFeeStroops.toString(),
      message: `Estimated fee is above ${Math.round(warningRatio * 100)}% of the configured ceiling.`,
    });
  }

  const checkNumeric = (
    metric: 'cpu_instructions' | 'read_bytes' | 'write_bytes',
    actual: number,
    limit: number,
    label: string,
  ): void => {
    if (actual > limit) {
      findings.push({
        metric,
        severity: 'blocker',
        actual: String(actual),
        limit: String(limit),
        message: `${label} (${actual}) exceeds ceiling (${limit}).`,
      });
    } else if (limit > 0 && actual / limit >= warningRatio) {
      findings.push({
        metric,
        severity: 'warning',
        actual: String(actual),
        limit: String(limit),
        message: `${label} (${actual}) is above ${Math.round(warningRatio * 100)}% of ceiling (${limit}).`,
      });
    }
  };

  checkNumeric('cpu_instructions', usage.cpuInstructions, limits.maxCpuInstructions, 'CPU instructions');
  checkNumeric('read_bytes', usage.readBytes, limits.maxReadBytes, 'Ledger read bytes');
  checkNumeric('write_bytes', usage.writeBytes, limits.maxWriteBytes, 'Ledger write bytes');

  const hasBlocker = findings.some((f) => f.severity === 'blocker');
  return Object.freeze({
    approvedForPrompt: !hasBlocker,
    usage: Object.freeze({ ...usage }),
    limits: Object.freeze({ ...limits }),
    findings: Object.freeze(findings),
  });
}

export function assertTransactionResourceBudget(
  usage: TransactionResourceUsage,
  overrides: Partial<ResourceBudgetLimits> = {},
): ResourceBudgetEvaluation {
  const evaluation = evaluateTransactionResourceBudget(usage, overrides);
  if (!evaluation.approvedForPrompt) {
    throw new ResourceBudgetExceededError(evaluation);
  }
  return evaluation;
}
