// A key replacement moves what this browser keeps sealed (`local/registry.ts`) to the new keys only
// after the server has them, and only while the worker holds both. A reload, a lock or a crash in
// between would leave the rest under keys nothing holds any more, the copies put by for a restore
// among them. So before the server is asked, each value's copy under the new keys is kept here,
// beside it, and written in its place at the next unlock if the normal resealing never got there.
// Only sealed values are stored.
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
    // The labels a store still has a value for.
    const found = new Set<string>();
    let shut = 0;
    const failed = await resealLocalStores(account, async (label, sealed) => {
      found.add(label);
      const to = next.get(`${label}\n${sealed}`);
      if (to === undefined) throw new Error('not among what was kept');
      try {
        await opens(label, to);
      } catch (error) {
        shut += 1;
        throw error;
      }
      return to;
    });
    // Nothing may read a store whose values couldn't be written: the next access tries again.
    if (failed.length > 0) throw new Error(`not sealed again: ${failed.join(', ')}`);
    // A copy that doesn't open (locked meanwhile, or the keys never changed) is tried again, and
    // one that matched nothing is kept: it may be the only one left.
    if (shut === 0 && entries.every(([label]) => found.has(label))) await forget(account);
  }

  return {
    forget,

    /** The key version the browser is on (`./gate`), kept in the clear beside the journal. */
    async version(account: string): Promise<number | undefined> {
      const idb = factory();
      if (!idb) return undefined;
      const raw: unknown = await withStore(idb, 'readonly', (s) => s.get(`keys/${account}`));
      return typeof raw === 'number' ? raw : undefined;
    },

    async setVersion(account: string, version: number): Promise<void> {
      const idb = factory();
      if (idb) await withStore(idb, 'readwrite', (s) => s.put(version, `keys/${account}`));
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
     * Writes each new copy where its old value still is, when it opens under the keys in use: a
     * replacement the server never made leaves every value as it is. Rejects where a store couldn't
     * be written.
     */
    finish: (account: string, opens: (label: string, sealed: string) => Promise<unknown>): Promise<void> =>
      alone(account, () => finishNow(account, opens)),
  };
}

export const resealJournal = createResealJournal(() => (typeof indexedDB === 'undefined' ? undefined : indexedDB));
