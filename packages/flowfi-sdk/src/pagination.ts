/**
 * Streaming-safe async iteration for cursor-paginated FlowFi API resources.
 *
 * Yields items lazily without buffering an entire collection in memory,
 * guards against infinite cursor loops, and honours `AbortSignal` cancellation.
 */

import { throwIfAborted } from './cancellation.js';

export interface PaginatedPage<T> {
  items: readonly T[];
  nextCursor?: string | null;
}

export type PageFetcher<T> = (
  cursor: string | undefined,
  signal?: AbortSignal,
) => Promise<PaginatedPage<T>>;

export interface PaginateOptions {
  initialCursor?: string;
  maxPages?: number;
  maxItems?: number;
  signal?: AbortSignal;
}

export class CursorCycleError extends Error {
  readonly cursor: string;

  constructor(cursor: string) {
    super(`Pagination cursor cycle detected for cursor "${cursor}"`);
    this.name = 'CursorCycleError';
    this.cursor = cursor;
  }
}

export async function* paginateAsync<T>(
  fetchPage: PageFetcher<T>,
  options: PaginateOptions = {},
): AsyncGenerator<T, void, undefined> {
  const maxPages = options.maxPages ?? Number.POSITIVE_INFINITY;
  const maxItems = options.maxItems ?? Number.POSITIVE_INFINITY;
  const seenCursors = new Set<string>();

  let cursor = options.initialCursor;
  if (cursor !== undefined) {
    seenCursors.add(cursor);
  }

  let pagesFetched = 0;
  let itemsYielded = 0;

  while (pagesFetched < maxPages && itemsYielded < maxItems) {
    throwIfAborted(options.signal);
    const page = await fetchPage(cursor, options.signal);
    pagesFetched += 1;

    for (const item of page.items) {
      throwIfAborted(options.signal);
      yield item;
      itemsYielded += 1;
      if (itemsYielded >= maxItems) {
        return;
      }
    }

    const next = page.nextCursor ?? undefined;
    if (!next) {
      return;
    }
    if (seenCursors.has(next)) {
      throw new CursorCycleError(next);
    }
    seenCursors.add(next);
    cursor = next;
  }
}

export async function collectPaginated<T>(
  fetchPage: PageFetcher<T>,
  options: PaginateOptions = {},
): Promise<T[]> {
  const results: T[] = [];
  for await (const item of paginateAsync(fetchPage, options)) {
    results.push(item);
  }
  return results;
}
