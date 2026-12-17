import { describe, expect, it } from "vitest";
import { rehearseTransaction } from "./transaction-rehearsal";

const SENDER = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
const RECIPIENT = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

describe("rehearseTransaction", () => {
  it("produces a clean side-effect-free report for a standard stream", () => {
    const report = rehearseTransaction({
      action: "create_stream",
      senderAddress: SENDER,
      recipientAddress: RECIPIENT,
      assetCode: "USDC",
      amountStroops: 500n * 10_000_000n,
      availableBalanceStroops: 5_000n * 10_000_000n,
      estimatedFeeStroops: 10_000n,
    });

    expect(report.sideEffectFree).toBe(true);
    expect(report.canProceed).toBe(true);
    expect(report.requiresHighValueConfirmation).toBe(false);
    expect(report.findings).toHaveLength(0);
    expect(report.remainingBalanceStroops).toBe(5_000n * 10_000_000n - 500n * 10_000_000n - 10_000n);
  });

  it("blocks insufficient balance and self-transfers", () => {
    const report = rehearseTransaction({
      action: "create_stream",
      senderAddress: SENDER,
      recipientAddress: SENDER,
      assetCode: "USDC",
      amountStroops: 2_000n,
      availableBalanceStroops: 1_000n,
    });

    expect(report.canProceed).toBe(false);
    expect(report.findings.map((f) => f.code)).toContain("SELF_TRANSFER");
    expect(report.findings.map((f) => f.code)).toContain("INSUFFICIENT_BALANCE");
  });

  it("flags high-value threshold and balance depletion warnings without blocking", () => {
    const report = rehearseTransaction({
      action: "top_up",
      senderAddress: SENDER,
      assetCode: "USDC",
      amountStroops: 15_000n * 10_000_000n,
      availableBalanceStroops: 16_000n * 10_000_000n,
      highValueThresholdStroops: 10_000n * 10_000_000n,
    });

    expect(report.canProceed).toBe(true);
    expect(report.requiresHighValueConfirmation).toBe(true);
    expect(report.findings.map((f) => f.code)).toContain("HIGH_VALUE_THRESHOLD");
    expect(report.findings.map((f) => f.code)).toContain("BALANCE_DEPLETION_WARNING");
  });
});
