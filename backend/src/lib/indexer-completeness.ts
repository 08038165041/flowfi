import { prisma } from './prisma.js';

/** Counts unresolved indexer events and explicitly discarded completeness incidents, capped. */
export async function getUnresolvedIndexerCompletenessCount(): Promise<number> {
  const [row] = await prisma.$queryRaw<Array<{ count: bigint }>>`
    SELECT LEAST(10001,
      (SELECT COUNT(*) FROM (
        SELECT 1 FROM "IndexerDeadLetterEvent" LIMIT 10001
      ) AS quarantined)
      +
      (SELECT COUNT(*) FROM (
        SELECT 1 FROM "IndexerCompletenessIncident"
        WHERE "resolvedAt" IS NULL
        LIMIT 10001
      ) AS discarded)
    )::bigint AS count
  `;
  return Number(row?.count ?? 0n);
}
