import type { OrganizationRole } from '../middleware/organization.js';
import type { TreasurySummary } from './organization.service.js';

type TreasuryReportField = keyof TreasurySummary;

export const ORGANIZATION_REPORT_VISIBILITY: Readonly<
  Record<OrganizationRole, ReadonlySet<TreasuryReportField>>
> = {
  OWNER: new Set([
    'organizationId',
    'network',
    'sourceLedger',
    'reconciliationStatus',
    'assets',
    'recordedFees',
    'outstandingLiabilities',
    'computedAt',
  ]),
  ADMIN: new Set([
    'organizationId',
    'network',
    'sourceLedger',
    'reconciliationStatus',
    'assets',
    'recordedFees',
    'outstandingLiabilities',
    'computedAt',
  ]),
  MEMBER: new Set([
    'organizationId',
    'network',
    'sourceLedger',
    'reconciliationStatus',
    'computedAt',
  ]),
};

/** Project report fields on the server before any response or export serialization. */
export function projectTreasuryReport(
  report: TreasurySummary,
  role: OrganizationRole,
): Partial<TreasurySummary> {
  const allowedFields = ORGANIZATION_REPORT_VISIBILITY[role];
  return Object.fromEntries(
    Object.entries(report).filter(([field]) => allowedFields.has(field as TreasuryReportField)),
  ) as Partial<TreasurySummary>;
}
