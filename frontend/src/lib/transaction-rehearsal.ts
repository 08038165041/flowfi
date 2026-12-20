/**
 * Side-effect-free transaction rehearsal engine for high-value actions.
 *
 * Evaluates a candidate stream or transfer payload purely in memory without
 * calling any wallet signer, mutating local storage, or performing network I/O.
 */

export type RehearsalAction = "create_stream" | "top_up" | "withdraw" | "cancel_stream";

export type RehearsalSeverity = "blocker" | "warning" | "info";

export interface RehearsalFinding {
  code:
    | "INVALID_AMOUNT"
    | "INSUFFICIENT_BALANCE"
    | "SELF_TRANSFER"
    | "MISSING_RECIPIENT"
    | "HIGH_VALUE_THRESHOLD"
    | "BALANCE_DEPLETION_WARNING";
  severity: RehearsalSeverity;
  message: string;
}

export interface TransactionRehearsalInput {
  action: RehearsalAction;
  senderAddress: string;
  recipientAddress?: string;
  assetCode: string;
  /** Amount in stroops (7 decimal places for Stellar assets). */
  amountStroops: bigint;
  /** Current available sender balance in stroops. */
  availableBalanceStroops: bigint;
  /** Estimated network + Soroban resource fee in stroops. */
  estimatedFeeStroops?: bigint;
  /** High-value threshold in stroops above which extra confirmation is required. */
  highValueThresholdStroops?: bigint;
}

export interface RehearsalReport {
  readonly action: RehearsalAction;
  readonly sideEffectFree: true;
  readonly canProceed: boolean;
  readonly requiresHighValueConfirmation: boolean;
  readonly amountStroops: bigint;
  readonly estimatedFeeStroops: bigint;
  readonly remainingBalanceStroops: bigint;
  readonly findings: readonly RehearsalFinding[];
}

const DEFAULT_HIGH_VALUE_THRESHOLD_STROOPS = 10_000n * 10_000_000n; // 10,000 units

export function rehearseTransaction(input: TransactionRehearsalInput): RehearsalReport {
  const findings: RehearsalFinding[] = [];
  const fee = input.estimatedFeeStroops ?? 0n;
  const threshold = input.highValueThresholdStroops ?? DEFAULT_HIGH_VALUE_THRESHOLD_STROOPS;

  if (input.amountStroops <= 0n) {
    findings.push({
      code: "INVALID_AMOUNT",
      severity: "blocker",
      message: "Transaction amount must be greater than zero.",
    });
  }

  if (input.action === "create_stream") {
    const trimmedRecipient = input.recipientAddress?.trim() ?? "";
    if (!trimmedRecipient) {
      findings.push({
        code: "MISSING_RECIPIENT",
        severity: "blocker",
        message: "A recipient address is required to create a payment stream.",
      });
    } else if (trimmedRecipient === input.senderAddress.trim()) {
      findings.push({
        code: "SELF_TRANSFER",
        severity: "blocker",
        message: "Sender and recipient addresses cannot be identical.",
      });
    }
  }

  const requiresBalance = input.action === "create_stream" || input.action === "top_up";
  const totalOutflow = requiresBalance ? input.amountStroops + fee : fee;
  const remainingBalance = input.availableBalanceStroops - totalOutflow;

  if (totalOutflow > input.availableBalanceStroops) {
    findings.push({
      code: "INSUFFICIENT_BALANCE",
      severity: "blocker",
      message: `Insufficient ${input.assetCode} balance to cover the action amount and estimated fee.`,
    });
  } else if (
    requiresBalance &&
    input.availableBalanceStroops > 0n &&
    remainingBalance * 10n < input.availableBalanceStroops
  ) {
    findings.push({
      code: "BALANCE_DEPLETION_WARNING",
      severity: "warning",
      message: `This action uses more than 90% of your available ${input.assetCode} balance.`,
    });
  }

  const requiresHighValueConfirmation = input.amountStroops >= threshold;
  if (requiresHighValueConfirmation) {
    findings.push({
      code: "HIGH_VALUE_THRESHOLD",
      severity: "warning",
      message: `Amount exceeds the high-value rehearsal threshold for ${input.assetCode}; explicit review is required before signing.`,
    });
  }

  const hasBlocker = findings.some((f) => f.severity === "blocker");

  return Object.freeze({
    action: input.action,
    sideEffectFree: true as const,
    canProceed: !hasBlocker,
    requiresHighValueConfirmation,
    amountStroops: input.amountStroops,
    estimatedFeeStroops: fee,
    remainingBalanceStroops: remainingBalance < 0n ? 0n : remainingBalance,
    findings: Object.freeze(findings),
  });
}
