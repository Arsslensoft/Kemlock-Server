// A key replacement moves what this browser keeps sealed (`local/registry.ts`) to the new keys only
// after the server has them, and only while the worker holds both. A reload, a lock or a crash in
// between would leave the rest under keys nothing holds any more, the copies put by for a restore
// among them. So before the server is asked, each value's copy under the new keys is kept here,
// beside it, and written in its place at the next unlock if the normal resealing never got there.
// Only sealed values are stored.
import { CryptoError } from '@/crypto/types';
import type { KeyMark } from './gate';
import { type Reseal, resealLocalStores } from './registry';

/** For one account: what each sealed value becomes, as `[label, old, new]`. */
export type Journal = Array<[string, string, string]>;

const DATABASE = 'kemlock-reseal';
const STORE = 'journal';

function open(factory: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = factory.open(DATABASE, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('indexeddb'));
    req.onblocked = () => reject(new Error('indexeddb'));
  });
}

async function withStore<T>(
  factory: IDBFactory,
  mode: IDBTransactionMode,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await open(factory);
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(STORE, mode);
      const req = run(tx.objectStore(STORE));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = () => reject(tx.error ?? new Error('indexeddb'));
      tx.onabort = () => reject(tx.error ?? new Error('indexeddb'));
    });
  } finally {
    db.close();
  }
}

export function createResealJournal(factory: () => IDBFactory | undefined) {
  async function load(account: string): Promise<Journal | null> {
    const idb = factory();
    if (!idb) return null;
    const raw: unknown = await withStore(idb, 'readonly', (s) => s.get(account));
    return typeof raw === 'string' ? (JSON.parse(raw) as Journal) : null;
  }

  async function forget(account: string): Promise<void> {
    const idb = factory();
    if (idb) await withStore(idb, 'readwrite', (s) => s.delete(account));
  }

  /** One at a time across tabs, where the browser can. */
  async function alone(account: string, run: () => Promise<void>): Promise<void> {
    const locks = typeof navigator === 'undefined' ? undefined : navigator.locks;
    if (locks) await locks.request(`kemlock-reseal/${account}`, run);
    else await run();
  }

  async function finishNow(account: string, opens: (label: string, sealed: string) => Promise<unknown>): Promise<void> {
    const entries = await load(account);
    if (!entries) return;
    const next = new Map(entries.map(([label, from, to]) => [`${label}\n${from}`, to]));
    // The copy for a value written again since it was kept: only where its label had one value.
    const byLabel = new Map<string, string | undefined>();
    for (const [label, , to] of entries) byLabel.set(label, byLabel.has(label) ? undefined : to);
    // The labels whose value is under the new keys, or is being written there.
    const moved = new Set<string>();
    let shut = 0;
    const mustOpen = async (label: string, sealed: string): Promise<void> => {
      try {
        await opens(label, sealed);
      } catch (error) {
        shut += 1;
        throw error;
      }
    };
    const failed = await resealLocalStores(account, async (label, sealed) => {
      const to = next.get(`${label}\n${sealed}`);
      if (to !== undefined) {
        await mustOpen(label, to);
        moved.add(label);
        return to;
      }
      try {
        await opens(label, sealed);
        // Written since, under the keys in use: it stands.
        moved.add(label);
      } catch (error) {
        // Only a value that doesn't open is one under other keys. A lock says nothing of it.
        if (!(error instanceof CryptoError && error.code === 'invalid')) {
          shut += 1;
          throw error;
        }
        // Written with the old keys between the copy and the replacement: nothing opens it now, and
        // the kept copy, where it opens, is what can still be had.
        const copy = byLabel.get(label);
        if (copy === undefined) throw error;
        await mustOpen(label, copy);
        moved.add(label);
        return copy;
      }
      throw new Error('already under the keys in use');
    });
    // Nothing may read a store whose values couldn't be written: the next access tries again.
    if (failed.length > 0) throw new Error(`not sealed again: ${failed.join(', ')}`);
    // A copy that doesn't open (locked meanwhile, or the keys never changed) is tried again, and the
    // journal stays until every value is moved: what it holds may be the only copy left.
    if (shut === 0 && entries.every(([label]) => moved.has(label))) await forget(account);
  }

  return {
    forget,

    /** Whether something is kept that `finish` has still to write. */
    async pending(account: string): Promise<boolean> {
      return (await load(account)) !== null;
    },

    /** The keys the browser is on (`./gate`), kept in the clear beside the journal. */
    async marked(account: string): Promise<KeyMark | undefined> {
      const idb = factory();
      if (!idb) return undefined;
      const raw = (await withStore(idb, 'readonly', (s) => s.get(`keys/${account}`))) as KeyMark | undefined;
      return typeof raw?.version === 'number' ? raw : undefined;
    },

    async setMarked(account: string, keys: KeyMark): Promise<void> {
      const idb = factory();
      if (idb) await withStore(idb, 'readwrite', (s) => s.put(keys, `keys/${account}`));
    },

    /** Keeps the new copy of everything the stores hold now, which `reseal` makes. */
    async prepare(account: string, reseal: Reseal): Promise<void> {
      const idb = factory();
      if (!idb) return;
      const entries: Journal = [];
      await resealLocalStores(account, async (label, sealed) => {
        entries.push([label, sealed, await reseal(label, sealed)]);
        // Nothing moves yet: a store leaves a value it is refused as it is.
        throw new Error('kept for later');
      });
      if (entries.length === 0) await forget(account);
      else await withStore(idb, 'readwrite', (s) => s.put(JSON.stringify(entries), account));
    },

    /**
     * Writes each new copy where its old value still is, or one written with the old keys since,
     * when it opens under the keys in use: a replacement the server never made leaves every value as
     * it is. Rejects where a store couldn't be written.
     */
    finish: (account: string, opens: (label: string, sealed: string) => Promise<unknown>): Promise<void> =>
      alone(account, () => finishNow(account, opens)),
  };
}

export const resealJournal = createResealJournal(() => (typeof indexedDB === 'undefined' ? undefined : indexedDB));
