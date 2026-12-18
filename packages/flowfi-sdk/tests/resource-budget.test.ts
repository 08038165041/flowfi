import { describe, expect, it } from 'vitest';
import {
  assertTransactionResourceBudget,
  evaluateTransactionResourceBudget,
  ResourceBudgetExceededError,
} from '../src/resource-budget.js';

describe('transaction resource-budget checks', () => {
  it('approves transactions within budget with zero findings', () => {
    const evalResult = evaluateTransactionResourceBudget({
      estimatedFeeStroops: 150_000n,
      cpuInstructions: 2_000_000,
      readBytes: 12_000,
      writeBytes: 4_000,
    });

    expect(evalResult.approvedForPrompt).toBe(true);
    expect(evalResult.findings).toHaveLength(0);
  });

  it('emits warnings near ceilings without blocking approval', () => {
    const evalResult = evaluateTransactionResourceBudget(
      {
        estimatedFeeStroops: 850_000n,
        cpuInstructions: 50_000,
        readBytes: 1_000,
        writeBytes: 500,
      },
      { maxFeeStroops: 1_000_000n, warningRatio: 0.8 },
    );

    expect(evalResult.approvedForPrompt).toBe(true);
    expect(evalResult.findings[0]?.severity).toBe('warning');
    expect(evalResult.findings[0]?.metric).toBe('fee_stroops');
  });

  it('blocks and throws when CPU or fee ceiling is exceeded', () => {
    expect(() =>
      assertTransactionResourceBudget(
        {
          estimatedFeeStroops: 2_000_000n,
          cpuInstructions: 500_000,
          readBytes: 1_000,
          writeBytes: 500,
        },
        { maxFeeStroops: 1_000_000n, maxCpuInstructions: 250_000 },
      ),
    ).toThrow(ResourceBudgetExceededError);
  });
});
