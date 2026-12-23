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

  return {
    forget,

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
     * replacement the server never made leaves every value as it is.
     */
    async finish(account: string, opens: (label: string, sealed: string) => Promise<unknown>): Promise<void> {
      const entries = await load(account);
      if (!entries) return;
      const next = new Map(entries.map(([label, from, to]) => [`${label}\n${from}`, to]));
      let shut = 0;
      await resealLocalStores(account, async (label, sealed) => {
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
      // A copy that doesn't open (locked meanwhile, or the keys never changed) is tried again.
      if (shut === 0) await forget(account);
    },
  };
}

export const resealJournal = createResealJournal(() => (typeof indexedDB === 'undefined' ? undefined : indexedDB));
