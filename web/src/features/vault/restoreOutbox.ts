// What a restore still has to send (restore.ts), kept in IndexedDB sealed by the worker under the
// account's user key (`sealLocal`), the way the manifest records are (src/manifest/records.ts). It
// outlives the tab and the lock on purpose: these may be the only copies there are. The page's own
// memory holds the same sealed text, for a browser that blocks storage.
import { type Reseal, registerLocalStore } from '@/local/registry';
import type { LocalSeal } from '@/spaces/anchors';
import type { ItemData } from './vault';

/** An item a restore has to write back, or delete again. */
export interface Unsent {
  id: string;
  owner: string;
  kind: string;
  /** The revision the page had; of a deletion, the tombstone's. */
  revision: number;
  collectionId?: string;
  data: ItemData;
  deleted?: boolean;
  /** The server has something else at this revision or a higher one. */
  differs?: boolean;
  /** The server turned it down. */
  refused?: boolean;
}

export interface RestoreState {
  owners: string[];
  items: Unsent[];
  /** Set once everything was read again from the restored server. */
  read?: boolean;
}

export interface OutboxStore {
  load(account: string): Promise<RestoreState | null>;
  /** Null drops it. Throws when it can't be sealed: nothing may be let go of then. */
  save(account: string, state: RestoreState | null): Promise<void>;
}

const DATABASE = 'kemlock-restore';
const STORE = 'outbox';
const labelOf = (account: string) => `restore/${account}`;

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

export function createOutboxStore(factory: IDBFactory | undefined, seal: LocalSeal): OutboxStore {
  const memory = new Map<string, string>();
  return {
    async load(account) {
      let sealed = memory.get(account);
      if (sealed === undefined && factory) {
        const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(account)).catch(() => undefined);
        if (typeof raw === 'string') sealed = raw;
      }
      if (sealed === undefined) return null;
      return JSON.parse(await seal.openLocal(labelOf(account), sealed)) as RestoreState;
    },
    async save(account, state) {
      if (state === null) {
        memory.delete(account);
        if (factory) await withStore(factory, 'readwrite', (s) => s.delete(account)).catch(() => undefined);
        return;
      }
      const sealed = await seal.sealLocal(labelOf(account), JSON.stringify(state));
      memory.set(account, sealed);
      // Storage that is blocked or full leaves this page's memory, which a lock does not clear.
      if (factory) await withStore(factory, 'readwrite', (s) => s.put(sealed, account)).catch(() => undefined);
    },
  };
}

/** Seals again what is kept for `account`, during a root-key rotation (src/local/registry.ts). */
export async function resealOutbox(factory: IDBFactory, account: string, reseal: Reseal): Promise<void> {
  const raw: unknown = await withStore(factory, 'readonly', (s) => s.get(account));
  if (typeof raw !== 'string') return;
  const moved = await reseal(labelOf(account), raw);
  await withStore(factory, 'readwrite', (s) => s.put(moved, account));
}

registerLocalStore({
  name: 'restore',
  async resealAll(account, reseal) {
    if (typeof indexedDB === 'undefined') return;
    await resealOutbox(indexedDB, account, reseal);
  },
});
