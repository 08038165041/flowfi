import { describe, expect, it } from 'vitest';
import { collectPaginated, CursorCycleError, paginateAsync } from '../src/pagination.js';

describe('paginateAsync', () => {
  it('streams across multiple cursor pages lazily', async () => {
    const pages: Record<string, { items: number[]; nextCursor?: string | null }> = {
      start: { items: [1, 2], nextCursor: 'p2' },
      p2: { items: [3, 4], nextCursor: 'p3' },
      p3: { items: [5], nextCursor: null },
    };

    const collected = await collectPaginated<number>(async (cursor) => {
      const key = cursor ?? 'start';
      return pages[key] ?? { items: [], nextCursor: null };
    });

    expect(collected).toEqual([1, 2, 3, 4, 5]);
  });

  it('respects maxItems and stops fetching additional pages', async () => {
    let calls = 0;
    const collected = await collectPaginated<number>(
      async (cursor) => {
        calls += 1;
        return cursor ? { items: [4, 5], nextCursor: null } : { items: [1, 2, 3], nextCursor: 'p2' };
      },
      { maxItems: 2 },
    );

    expect(collected).toEqual([1, 2]);
    expect(calls).toBe(1);
  });

  it('throws CursorCycleError on repeated cursors', async () => {
    const gen = paginateAsync<number>(async () => ({ items: [1], nextCursor: 'loop' }));
    const results: number[] = [];
    await expect(async () => {
      for await (const item of gen) {
        results.push(item);
      }
    }).rejects.toBeInstanceOf(CursorCycleError);
  });
});
