import { describe, expect, it } from 'vitest';
import { DryRunClient, DryRunSubmissionForbiddenError } from '../src/dry-run.js';

describe('DryRunClient', () => {
  it('simulates an operation with signed=false and submitted=false', async () => {
    const client = new DryRunClient(async () => ({
      estimatedFeeStroops: 120_000n,
      cpuInstructions: 450_000,
      warnings: ['Fee includes 25% safety buffer'],
    }));

    const result = await client.execute('create_stream', {
      amountStroops: '10000000',
      durationSeconds: 3600,
    });

    expect(result.valid).toBe(true);
    expect(result.signed).toBe(false);
    expect(result.submitted).toBe(false);
    expect(result.estimate?.estimatedFeeStroops).toBe(120_000n);
    expect(result.warnings).toEqual(['Fee includes 25% safety buffer']);
  });

  it('rejects payloads containing signing or submission properties', async () => {
    const client = new DryRunClient(() => ({ estimatedFeeStroops: 100n }));
    await expect(
      client.execute('withdraw', { streamId: '1', signedXdr: 'AAAA...' }),
    ).rejects.toBeInstanceOf(DryRunSubmissionForbiddenError);
  });

  it('forbids calling submitSignedTransaction', () => {
    const client = new DryRunClient(() => ({ estimatedFeeStroops: 100n }));
    expect(() => client.submitSignedTransaction()).toThrow(DryRunSubmissionForbiddenError);
  });
});
