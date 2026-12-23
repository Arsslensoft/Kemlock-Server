import { describe, expect, it } from 'vitest';
import { BATCH_BYTES, BATCH_SIZE, inBatches, writeBytes } from './batches';

describe('inBatches', () => {
  it('splits by size as well as by count', () => {
    // 500 items of 20 KB each: one batch by count, and far over what the server reads.
    const items = Array.from({ length: 500 }, () => [{ note: 'x'.repeat(20_000) }]);
    const batches = inBatches(items, writeBytes);
    expect(batches.length).toBeGreaterThan(2);
    for (const batch of batches) {
      expect(batch.reduce((sum, data) => sum + writeBytes(data), 0)).toBeLessThanOrEqual(BATCH_BYTES);
    }
    expect(batches.flat()).toHaveLength(500);
  });

  it('keeps a group in one batch', () => {
    const singles = Array.from({ length: BATCH_SIZE - 1 }, (_, i) => [i]);
    expect(inBatches([...singles, [1000, 1001]], () => 1).map((batch) => batch.length)).toEqual([499, 2]);
  });
});
