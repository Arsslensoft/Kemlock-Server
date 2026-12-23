// How an import's writes are cut into `items:batch` calls: by count, and by size, as the server
// reads no more than 6 MiB of a request (kemlock-core splits by both too).

/** The most writes a batch holds: the server's count. */
export const BATCH_SIZE = 500;
/** The most the server reads of a request. */
export const REQUEST_BYTES = 6 * 1024 * 1024;
/** The most a batch is planned to send, leaving the server's 6 MiB room to spare. */
export const BATCH_BYTES = 4 * 1024 * 1024;
/** What a write sends besides its item's data: the signature (some 6.3 KiB), the item key, names. */
const WRITE_BYTES = 7 * 1024;

/** About what writing an item of `data` sends: the body sealed and in base64, and what goes with it. */
export function writeBytes(data: unknown): number {
  const json = new TextEncoder().encode(JSON.stringify(data) ?? '').length;
  return Math.ceil((json + 64) / 3) * 4 + WRITE_BYTES;
}

/**
 * `groups` packed into batches, in order. A group goes whole into one batch, so what links to each
 * other is stored together; only one too big for a batch of its own is cut.
 */
export function inBatches<T>(groups: T[][], bytes: (entry: T) => number): T[][] {
  const batches: T[][] = [];
  let batch: T[] = [];
  let size = 0;
  const close = () => {
    if (batch.length > 0) batches.push(batch);
    batch = [];
    size = 0;
  };
  const fits = (count: number, more: number) => batch.length + count <= BATCH_SIZE && size + more <= BATCH_BYTES;
  for (const group of groups) {
    const sizes = group.map(bytes);
    if (!fits(group.length, sizes.reduce((sum, one) => sum + one, 0))) close();
    group.forEach((entry, at) => {
      const one = sizes[at] ?? 0;
      if (batch.length > 0 && !fits(1, one)) close();
      batch.push(entry);
      size += one;
    });
  }
  close();
  return batches;
}
