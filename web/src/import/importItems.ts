// Seals imported items in this browser and writes them a batch at a time (batches.ts), all or none
// within a batch. Nothing of the file reaches the server in the clear: it sees ciphertext, as for
// any saved item.
//
// An import that stopped half-way is run again: each item keeps, inside its sealed body, a mark of
// the file and the entry it came from (`importedFrom`), and one the vault already holds is not
// written twice. The mark takes the whole file to work out, and only those who can open the item
// read it.
import { saveBatch } from '@/features/vault/batch';
import type { ItemData, VaultDeps, VaultStore } from '@/features/vault/vault';
import { inBatches, writeBytes } from './batches';
import { renamed } from './restore';
import type { NewItem } from './toItems';

/** The member that says where an imported item came from. */
export const IMPORTED_FROM = 'importedFrom';

export interface ImportOutcome {
  imported: number;
  /** Entries an earlier run of the same file already put here, in the Trash or not. */
  present: number;
}

/** What differs between two readings of one file: new ids, times stamped on reading, and links by those ids. */
const PER_READING = new Set(['id', 'updatedAt', 'addedAt', 'links', 'linkedLoginId', 'accountId', IMPORTED_FROM]);

/** `value` without what differs between readings, its members in one order. */
function steady(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(steady);
  if (typeof value !== 'object' || value === null) return value;
  const entries = Object.entries(value)
    .filter(([key, entry]) => !PER_READING.has(key) && entry !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : 1));
  return Object.fromEntries(entries.map(([key, entry]) => [key, steady(entry)]));
}

async function digest(bytes: Uint8Array): Promise<string> {
  const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes as BufferSource);
  return [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** What says one file, read as `format`, from another. */
export async function sourceMark(file: Uint8Array, format: string): Promise<string> {
  return `${await digest(file)}|${format}`;
}

/** The mark of each item of `source`: entries that are alike are told apart by their count. */
async function marks(source: string, items: NewItem[]): Promise<string[]> {
  const seen = new Map<string, number>();
  const out: string[] = [];
  for (const item of items) {
    const what = JSON.stringify([item.kind, item.origin ?? steady(item.data)]);
    const nth = seen.get(what) ?? 0;
    seen.set(what, nth + 1);
    out.push((await digest(new TextEncoder().encode(JSON.stringify([source, what, nth])))).slice(0, 32));
  }
  return out;
}

/** The items that name each other (a login, its code, its passkeys), each set together. */
function linkedGroups(items: NewItem[]): NewItem[][] {
  const index = new Map(items.map((item, at) => [item.id, at]));
  const parent = items.map((_, at) => at);
  const root = (at: number): number => {
    let top = at;
    while (parent[top] !== top) top = parent[top] as number;
    parent[at] = top;
    return top;
  };
  const visit = (value: unknown, from: number): void => {
    if (typeof value === 'string') {
      const to = index.get(value);
      if (to !== undefined) parent[root(to)] = root(from);
    } else if (typeof value === 'object' && value !== null) {
      for (const entry of Object.values(value)) visit(entry, from);
    }
  };
  items.forEach((item, at) => visit(item.data, at));
  const groups = new Map<number, NewItem[]>();
  items.forEach((item, at) => groups.set(root(at), [...(groups.get(root(at)) ?? []), item]));
  return [...groups.values()];
}

/**
 * Writes `items` into `owner` (`user:<uuid>` or `space:<uuid>`). `onProgress` is told how many are
 * there after each batch. A failed batch throws and leaves earlier batches written: run again with
 * the same `source` (`sourceMark`) on a store that has synced since, it writes only the rest.
 */
export async function importItems(
  deps: VaultDeps,
  store: VaultStore,
  items: NewItem[],
  owner: string,
  onProgress?: (done: number, total: number) => void,
  source?: string,
): Promise<ImportOutcome> {
  const mark = source === undefined ? [] : await marks(source, items);
  const held = new Map<string, string>();
  for (const item of store.items.values()) {
    const from = item.data?.[IMPORTED_FROM];
    if (item.owner === owner && typeof from === 'string') held.set(from, item.id);
  }
  // The ids of this reading whose entry is already here, by the id it has here.
  const here = new Map<string, string>();
  const missing: NewItem[] = [];
  items.forEach((item, at) => {
    const from = mark[at];
    const id = from === undefined ? undefined : held.get(from);
    if (id !== undefined) here.set(item.id, id);
    else missing.push(from === undefined ? item : { ...item, data: { ...item.data, [IMPORTED_FROM]: from } });
  });
  // What links to an entry already here links to the item it is.
  const rest = here.size === 0 ? missing : missing.map((item) => ({ ...item, data: renamed(item.data, here) as ItemData }));

  const present = here.size;
  let done = 0;
  if (present > 0) onProgress?.(present, items.length);
  for (const chunk of inBatches(linkedGroups(rest), (item) => writeBytes(item.data))) {
    const ids = chunk.map((item) => item.id);
    let next = 0;
    await saveBatch(
      { ...deps, newId: () => ids[next++] ?? globalThis.crypto.randomUUID() },
      store,
      chunk.map((item) => ({ kind: item.kind, owner, fields: item.data })),
    );
    done += chunk.length;
    onProgress?.(present + done, items.length);
  }
  return { imported: done, present };
}
