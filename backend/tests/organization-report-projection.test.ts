import { describe, expect, it } from 'vitest';
import { projectTreasuryReport } from '../src/services/organization-report-projection.service.js';
import type { TreasurySummary } from '../src/services/organization.service.js';

const report: TreasurySummary = {
  organizationId: 'org-1',
  network: 'testnet',
  sourceLedger: { ledgerSequence: 10, processedAt: '2026-01-01T00:00:00.000Z' },
  reconciliationStatus: 'reconciled',
  assets: [{ token: 'token-1', deposited: '100', withdrawn: '10', balance: '90' }],
  recordedFees: { 'token-1': '5' },
  outstandingLiabilities: '90',
  computedAt: '2026-01-01T00:00:00.000Z',
};

describe('organization treasury report projection', () => {
  it('omits financial totals for members before serialization', () => {
    const projected = projectTreasuryReport(report, 'MEMBER');

    expect(projected).toEqual({
      organizationId: report.organizationId,
      network: report.network,
      sourceLedger: report.sourceLedger,
      reconciliationStatus: report.reconciliationStatus,
      computedAt: report.computedAt,
    });
    expect(projected).not.toHaveProperty('assets');
    expect(projected).not.toHaveProperty('recordedFees');
    expect(projected).not.toHaveProperty('outstandingLiabilities');
  });

  it.each(['OWNER', 'ADMIN'] as const)('%s retains authorized financial summary fields', (role) => {
    expect(projectTreasuryReport(report, role)).toEqual(report);
  });
});
